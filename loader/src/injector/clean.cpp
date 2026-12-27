#include <linux/mman.h>
#include <link.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include <lsplt.hpp>

#ifndef PR_SET_VMA
#define PR_SET_VMA 0x53564d41
#endif
#ifndef PR_SET_VMA_ANON_NAME
#define PR_SET_VMA_ANON_NAME 0
#endif

#include "atexit.hpp"
#include "cfi.hpp"
#include "daemon.hpp"
#include "dl.hpp"
#include "fossil.hpp"
#include "linker.hpp"
#include "logging.hpp"
#include "obfuscated_string.hpp"
#include "solist.hpp"
#include "zn_hook.hpp"
#include "zygisk.hpp"

void clean_libc_trace() {
    const auto status = Atexit::scrubFingerprint();
    if (status != Atexit::ScrubStatus::kDone && status != Atexit::ScrubStatus::kNothingToScrub) {
        LOGW("atexit fingerprint left in place: %s", Atexit::describe(status));
    }
}

bool clean_linker_trace(const char *path, size_t loaded_modules, size_t unloaded_modules,
                        bool unload_soinfo, uintptr_t *out_base, size_t *out_size) {
    LOGV("cleaning linker trace for path %s", path);
    const bool dropped = Linker::dropSoPath(path, unload_soinfo, out_base, out_size);

    if (unload_soinfo && dropped) {
        Linker::resetCounters(loaded_modules, loaded_modules);
    } else {
        Linker::resetCounters(loaded_modules, unloaded_modules);
    }
    return dropped;
}

bool clean_self_linker_trace(size_t loaded_modules, size_t unloaded_modules, bool unload_soinfo,
                             uintptr_t *out_base, size_t *out_size) {
    char name_buf[kSelfLibraryName.size()];
    auto name = kSelfLibraryName.decode(name_buf);
    bool dropped = clean_linker_trace(name.data(), loaded_modules, unloaded_modules, unload_soinfo,
                                      out_base, out_size);
    wipe_buffer(name_buf);
    return dropped;
}

// Reads the trimmed value of the last `key=...` line in config.prop into `out`.
bool read_config_value(const char *key, char *out, size_t out_len) {
    if (key == nullptr || key[0] == '\0' || out == nullptr || out_len == 0) return false;
    out[0] = '\0';

    constexpr std::string_view kConfigName = "/config.prop";
    char tmp_path[256];
    char config_path[288];
    size_t tmp_len = zygiskd::GetTmpPath(tmp_path, sizeof(tmp_path));
    if (tmp_len == 0 || tmp_len + kConfigName.size() >= sizeof(config_path)) {
        wipe_buffer(tmp_path);
        return false;
    }
    memcpy(config_path, tmp_path, tmp_len);
    memcpy(config_path + tmp_len, kConfigName.data(), kConfigName.size() + 1);
    wipe_buffer(tmp_path);
    std::array<char, 1024> io_buf{};
    ScopedWipe wipe_io(io_buf);
    FILE *fp = fopen(config_path, "re");
    wipe_buffer(config_path);
    if (fp == nullptr) return false;
    setvbuf(fp, io_buf.data(), _IOFBF, io_buf.size());

    const size_t key_len = strlen(key);
    char line[128];
    ScopedWipe wipe_line(line);
    bool found = false;
    while (fgets(line, sizeof(line), fp) != nullptr) {
        char *end = line + strlen(line);
        while (end > line && (end[-1] == '\n' || end[-1] == '\r' || end[-1] == ' ' ||
                              end[-1] == '\t')) {
            *--end = '\0';
        }
        if (strncmp(line, key, key_len) == 0 && line[key_len] == '=') {
            snprintf(out, out_len, "%s", line + key_len + 1);
            found = true;
        }
    }
    fclose(fp);
    return found;
}

namespace {
std::atomic<bool> g_has_config_overrides{false};
std::atomic<bool> g_override_anon_mem{false};
std::atomic<bool> g_override_custom_linker{false};
std::atomic<int> g_override_plt_engine{0};
}  // namespace

void set_config_overrides(bool anon_mem, bool custom_linker, int plt_engine) {
    g_override_anon_mem.store(anon_mem, std::memory_order_relaxed);
    g_override_custom_linker.store(custom_linker, std::memory_order_relaxed);
    g_override_plt_engine.store(plt_engine, std::memory_order_relaxed);
    g_has_config_overrides.store(true, std::memory_order_release);
}

bool get_plt_engine_override(int *plt_engine) {
    if (!g_has_config_overrides.load(std::memory_order_acquire)) return false;
    if (plt_engine != nullptr) {
        *plt_engine = g_override_plt_engine.load(std::memory_order_relaxed);
    }
    return true;
}

// True if config.prop configures `key` to match `value` exactly.
static bool config_line_present(const char *key, const char *value) {
    char actual[64];
    return value != nullptr && read_config_value(key, actual, sizeof(actual)) &&
           strcmp(actual, value) == 0;
}

bool is_anonymous_memory_enabled() {
    if (g_has_config_overrides.load(std::memory_order_acquire)) {
        return g_override_anon_mem.load(std::memory_order_relaxed);
    }
    return config_line_present("anonymous_memory", "1");
}

// Opt-in, like anonymous_memory: the custom module loader (loader/src/linker/) is
// experimental, so a missing config.prop (fresh install) or a config without the key
// keeps the plain android_dlopen_ext path until the WebUI explicitly turns it on.
bool is_custom_linker_enabled() {
    if (g_has_config_overrides.load(std::memory_order_acquire)) {
        return g_override_custom_linker.load(std::memory_order_relaxed);
    }
    return config_line_present("custom_linker", "1");
}

// PLT hook engine for ZN modules: yukiplt (default), bytehook, or lsplt.
bool is_lsplt_engine_configured() {
    if (g_has_config_overrides.load(std::memory_order_acquire)) {
        return g_override_plt_engine.load(std::memory_order_relaxed) == 2;
    }
    return config_line_present("plt_engine", "lsplt");
}

static size_t page_size() {
    long sz = sysconf(_SC_PAGESIZE);
    return sz > 0 ? static_cast<size_t>(sz) : 4096;
}

static inline uintptr_t page_down(uintptr_t addr, size_t pg) {
    return addr & ~(static_cast<uintptr_t>(pg) - 1);
}

static inline uintptr_t page_up(uintptr_t addr, size_t pg) {
    return (addr + pg - 1) & ~(static_cast<uintptr_t>(pg) - 1);
}

static inline uintptr_t elf_runtime_address(ElfW(Addr) load_bias, ElfW(Addr) value) {
    return static_cast<uintptr_t>(load_bias + value);
}

/* Android bionic CFI shadow format */
constexpr uintptr_t kCfiShadowGranularity = linker::kCfiShadowGranularity;  // 256 KiB
constexpr uintptr_t kCfiShadowEntrySize = sizeof(uint16_t);

namespace {

struct FcloseDeleter {
    void operator()(FILE *fp) const noexcept { fclose(fp); }
};
using ScopedFile = std::unique_ptr<FILE, FcloseDeleter>;

struct CfiShadowSpan {
    uintptr_t start = 0;
    uintptr_t end = 0;
    int prot = 0;
};

struct CfiShadowRange {
    uintptr_t start = 0;
    uintptr_t end = 0;
    std::vector<CfiShadowSpan> spans;
};

struct AddrSpan {
    uintptr_t start = 0;
    uintptr_t end = 0;
};

// Heap-allocated granule refcount table tracking 256 KiB granules flipped 0 -> 1
// by register_cfi_unchecked(). Keeping the mutex and vector on the heap (rather than
// in libzygisk.so's .bss) ensures self-anonymization via copy+mremap never tears a
// futex or loses state, and lazy creation avoids any heap allocation when unused
// (e.g. denylist/excluded apps that unmap libzygisk.so).
struct CfiGranuleRefTable {
    std::mutex lock;
    // Sorted by 256 KiB granule index (addr >> kCfiShadowGranularity).
    std::vector<std::pair<uintptr_t, uint32_t>> entries;

    [[nodiscard]] bool has_ref(uintptr_t granule) const noexcept {
        const auto it = std::lower_bound(
            entries.begin(), entries.end(), granule,
            [](const auto &e, uintptr_t g) { return e.first < g; });
        return it != entries.end() && it->first == granule && it->second > 0;
    }

    void increment_or_insert(uintptr_t granule) {
        const auto it = std::lower_bound(
            entries.begin(), entries.end(), granule,
            [](const auto &e, uintptr_t g) { return e.first < g; });
        if (it != entries.end() && it->first == granule) {
            ++it->second;
        } else {
            entries.emplace(it, granule, 1u);
        }
    }

    void increment_if_present(uintptr_t granule) noexcept {
        const auto it = std::lower_bound(
            entries.begin(), entries.end(), granule,
            [](const auto &e, uintptr_t g) { return e.first < g; });
        if (it != entries.end() && it->first == granule) {
            ++it->second;
        }
    }

    void decrement_range_and_collect_zero(uintptr_t first_granule, uintptr_t last_granule,
                                          std::vector<uintptr_t> &out_zeroed) {
        auto it = std::lower_bound(
            entries.begin(), entries.end(), first_granule,
            [](const auto &e, uintptr_t g) { return e.first < g; });
        while (it != entries.end() && it->first <= last_granule) {
            if (it->second <= 1u) {
                out_zeroed.push_back(it->first);
                it = entries.erase(it);
            } else {
                --it->second;
                ++it;
            }
        }
    }
};

std::atomic<CfiGranuleRefTable *> g_cfi_ref_table{nullptr};

[[nodiscard]] CfiGranuleRefTable *try_get_cfi_ref_table() noexcept {
    return g_cfi_ref_table.load(std::memory_order_acquire);
}

[[nodiscard]] CfiGranuleRefTable &get_or_create_cfi_ref_table() {
    if (auto *tbl = g_cfi_ref_table.load(std::memory_order_acquire)) {
        return *tbl;
    }
    auto *fresh = new CfiGranuleRefTable();
    CfiGranuleRefTable *expected = nullptr;
    if (!g_cfi_ref_table.compare_exchange_strong(expected, fresh, std::memory_order_acq_rel,
                                                 std::memory_order_acquire)) {
        delete fresh;
        return *expected;
    }
    return *fresh;
}

[[nodiscard]] int span_prot_at(const CfiShadowRange &shadow, uintptr_t page_addr) noexcept {
    for (const auto &span : shadow.spans) {
        if (page_addr >= span.start && page_addr < span.end) {
            return span.prot;
        }
    }
    return PROT_NONE;
}

[[nodiscard]] bool is_all_zero_bytes(const uint8_t *data, size_t len) noexcept {
    for (size_t i = 0; i < len; ++i) {
        if (data[i] != 0) return false;
    }
    return true;
}

[[nodiscard]] bool is_page_all_zero(uintptr_t page_addr, size_t pg) noexcept {
    const auto *words = reinterpret_cast<const uint64_t *>(page_addr);
    const size_t nwords = pg / sizeof(uint64_t);
    for (size_t i = 0; i < nwords; ++i) {
        if (words[i] != 0) return false;
    }
    return true;
}

[[nodiscard]] bool granule_overlaps_spans(uintptr_t granule,
                                          std::span<const AddrSpan> spans) noexcept {
    const uintptr_t g_start = granule << kCfiShadowGranularity;
    const uintptr_t g_end_incl = g_start | (linker::kCfiGranuleSize - 1);
    for (const auto &s : spans) {
        if (s.end <= s.start) continue;
        const uintptr_t s_end_incl = s.end - 1;
        if (s.start <= g_end_incl && s_end_incl >= g_start) {
            return true;
        }
    }
    return false;
}

// Single-pass /proc/self/maps scan: locates "[anon:cfi shadow]" recording each
// sub-VMA's exact original permissions, and optionally collects all PROT_EXEC VMAs
// outside [exclude_base, exclude_base + exclude_size).
[[nodiscard]] bool scan_cfi_maps(CfiShadowRange *out_shadow,
                                 std::vector<AddrSpan> *out_other_exec_spans = nullptr,
                                 uintptr_t exclude_base = 0, size_t exclude_size = 0) {
    std::array<char, 4096> io_buf{};
    ScopedWipe wipe_io(io_buf);
    ScopedFile fp{fopen("/proc/self/maps", "re")};
    if (!fp) return false;
    setvbuf(fp.get(), io_buf.data(), _IOFBF, io_buf.size());

    const uintptr_t exclude_end =
        (exclude_size != 0 && exclude_size <= UINTPTR_MAX - exclude_base)
            ? (exclude_base + exclude_size)
            : exclude_base;

    std::array<char, 512> line{};
    ScopedWipe wipe_line(line);
    CfiShadowRange run, best;
    while (fgets(line.data(), static_cast<int>(line.size()), fp.get()) != nullptr) {
        if (strchr(line.data(), '\n') == nullptr) {
            int ch = 0;
            while ((ch = fgetc(fp.get())) != '\n' && ch != EOF) {
            }
        }
        unsigned long start = 0, end = 0;
        std::array<char, 5> perms{};
        if (sscanf(line.data(), "%lx-%lx %4s", &start, &end, perms.data()) < 3) continue;
        if (end <= start) continue;

        const int prot = (perms[0] == 'r' ? PROT_READ : 0) |
                         (perms[1] == 'w' ? PROT_WRITE : 0) |
                         (perms[2] == 'x' ? PROT_EXEC : 0);

        if (strstr(line.data(), "[anon:cfi shadow]") != nullptr) {
            if (run.end != 0 && run.end == start) {
                run.end = end;
            } else {
                run.start = start;
                run.end = end;
                run.spans.clear();
            }
            if (!run.spans.empty() && run.spans.back().end == start &&
                run.spans.back().prot == prot) {
                run.spans.back().end = end;
            } else {
                run.spans.push_back(CfiShadowSpan{start, end, prot});
            }
            if (run.end - run.start > best.end - best.start) best = run;
        } else if (out_other_exec_spans != nullptr && (prot & PROT_EXEC) != 0) {
            if (exclude_end > exclude_base) {
                if (start < exclude_base) {
                    out_other_exec_spans->push_back(
                        AddrSpan{start, std::min<uintptr_t>(end, exclude_base)});
                }
                if (end > exclude_end) {
                    out_other_exec_spans->push_back(
                        AddrSpan{std::max<uintptr_t>(start, exclude_end), end});
                }
            } else {
                out_other_exec_spans->push_back(AddrSpan{start, end});
            }
        }
    }
    if (best.end == 0) return false;
    *out_shadow = std::move(best);
    return true;
}

// Collect active custom-linker Image spans (excluding [exclude_base, exclude_base + exclude_size))
// and active StubPool RX slab spans. Called BEFORE locking CfiGranuleRefTable::lock so our lock
// hierarchy always matches StubPool::mutex_ -> CfiGranuleRefTable::lock.
void collect_active_runtime_spans(uintptr_t exclude_base, size_t exclude_size,
                                  std::vector<AddrSpan> &out) {
    struct ImageCollectCtx {
        uintptr_t exclude_base;
        size_t exclude_size;
        std::vector<AddrSpan> *out;
    } img_ctx{exclude_base, exclude_size, &out};

    linker::ForEachImage(
        [](linker::Image *img, void *arg) {
            auto *ctx = static_cast<ImageCollectCtx *>(arg);
            if (img == nullptr || img->map_start() == 0 || img->size() == 0) return;
            if (img->map_start() == ctx->exclude_base && img->size() == ctx->exclude_size) return;
            if (img->size() <= UINTPTR_MAX - img->map_start()) {
                ctx->out->push_back(AddrSpan{img->map_start(), img->map_start() + img->size()});
            }
        },
        &img_ctx);

    zn::hook::forEachStubSlab(
        [](uintptr_t code_base, size_t size, void *arg) {
            auto *spans = static_cast<std::vector<AddrSpan> *>(arg);
            if (code_base != 0 && size != 0 && size <= UINTPTR_MAX - code_base) {
                spans->push_back(AddrSpan{code_base, code_base + size});
            }
        },
        &out);
}

void clear_safe_cfi_granules_locked(uintptr_t exclude_base, size_t exclude_size,
                                    std::vector<uintptr_t> candidates,
                                    const std::vector<AddrSpan> &runtime_spans,
                                    const CfiGranuleRefTable *table) {
    if (candidates.empty()) return;

    CfiShadowRange shadow;
    std::vector<AddrSpan> occupied_spans = runtime_spans;
    if (!scan_cfi_maps(&shadow, &occupied_spans, exclude_base, exclude_size)) return;

    const uintptr_t shadow_bytes = shadow.end - shadow.start;
    std::sort(candidates.begin(), candidates.end());
    candidates.erase(std::unique(candidates.begin(), candidates.end()), candidates.end());

    std::vector<uintptr_t> safe_granules;
    safe_granules.reserve(candidates.size());
    for (const uintptr_t g : candidates) {
        if (g > (UINTPTR_MAX >> 1)) continue;
        const uintptr_t off = g << 1;
        if (off > shadow_bytes || shadow_bytes - off < kCfiShadowEntrySize) continue;
        if (table != nullptr && table->has_ref(g)) continue;
        if (granule_overlaps_spans(g, occupied_spans)) continue;
        safe_granules.push_back(g);
    }
    if (safe_granules.empty()) return;

    const size_t pg = page_size();
    int total_cleared = 0;
    size_t idx = 0;
    while (idx < safe_granules.size()) {
        const uintptr_t first_slot = shadow.start + (safe_granules[idx] << 1);
        const uintptr_t page_addr = page_down(first_slot, pg);
        const uintptr_t page_end = page_addr + pg;

        size_t next = idx + 1;
        while (next < safe_granules.size()) {
            const uintptr_t slot_addr = shadow.start + (safe_granules[next] << 1);
            if (slot_addr >= page_end) break;
            ++next;
        }

        const int orig_prot = span_prot_at(shadow, page_addr);
        if ((orig_prot & PROT_READ) == 0) {
            // Untouched PROT_NONE page: already logically zero; never promote to PROT_READ.
            idx = next;
            continue;
        }

        const std::span<const uintptr_t> page_granules{safe_granules.data() + idx, next - idx};
        bool any_unchecked = false;
        for (const uintptr_t g : page_granules) {
            const auto *slot = reinterpret_cast<const uint16_t *>(shadow.start + (g << 1));
            if (*slot == linker::kCfiUncheckedShadow) {
                any_unchecked = true;
                break;
            }
        }
        if (!any_unchecked) {
            idx = next;
            continue;
        }

        const bool need_mprotect = (orig_prot & PROT_WRITE) == 0;
        if (need_mprotect &&
            mprotect(reinterpret_cast<void *>(page_addr), pg, orig_prot | PROT_WRITE) != 0) {
            LOGE("cfi-shadow: clear make writable failed");
            idx = next;
            continue;
        }

        const int cleared =
            linker::CfiClearUncheckedRange(shadow.start, shadow.end, page_granules);
        total_cleared += cleared;
        const bool page_empty = cleared > 0 && is_page_all_zero(page_addr, pg);

        // Never mprotect back to PROT_NONE without Bionic's g_dl_mutex; keep orig_prot
        // (which has PROT_READ) so concurrent __cfi_slowpath reads see 0 without faulting.
        bool prot_restored = true;
        if (need_mprotect &&
            mprotect(reinterpret_cast<void *>(page_addr), pg, orig_prot) != 0) {
            LOGE("cfi-shadow: clear restore protection failed");
            prot_restored = false;
        }
        if (page_empty && need_mprotect && prot_restored) {
            static_cast<void>(madvise(reinterpret_cast<void *>(page_addr), pg, MADV_DONTNEED));
        }

        idx = next;
    }

    if (total_cleared > 0) {
        LOGV("cfi-shadow: cleared %d granule(s) for [%p, %p]", total_cleared,
             reinterpret_cast<void *>(exclude_base),
             reinterpret_cast<void *>(exclude_base + exclude_size));
    }
}

}  // namespace

static inline uintptr_t cfi_shadow_offset(uintptr_t addr) {
    return linker::CfiShadowByteOffset(addr);
}

static bool find_cfi_shadow(CfiShadowRange *out) { return scan_cfi_maps(out); }

SavedCfiShadow backup_cfi_shadow(uintptr_t base, size_t size) {
    SavedCfiShadow saved;
    if (base == 0 || size == 0 || size - 1 > UINTPTR_MAX - base) return saved;

    CfiShadowRange shadow;
    if (!find_cfi_shadow(&shadow)) return saved;

    const uintptr_t end = base + size - 1;
    const uintptr_t src = shadow.start + cfi_shadow_offset(base);
    const uintptr_t src_end = shadow.start + cfi_shadow_offset(end) + kCfiShadowEntrySize;
    if (src < shadow.start || src_end > shadow.end || src_end <= src) {
        return saved;
    }

    const size_t byte_len = src_end - src;
    saved.dst_addr = src;
    saved.shadow_data.assign(byte_len, 0);
    for (const auto &span : shadow.spans) {
        if ((span.prot & PROT_READ) == 0) continue;
        const uintptr_t copy_start = std::max(src, span.start);
        const uintptr_t copy_end = std::min(src_end, span.end);
        if (copy_start < copy_end) {
            memcpy(saved.shadow_data.data() + (copy_start - src),
                   reinterpret_cast<const void *>(copy_start), copy_end - copy_start);
        }
    }
    LOGV("cfi-shadow: backed up %zu bytes for [%p, %p]", byte_len,
         reinterpret_cast<void *>(base), reinterpret_cast<void *>(base + size));
    return saved;
}

bool restore_cfi_shadow(const SavedCfiShadow &saved) {
    if (saved.dst_addr == 0 || saved.shadow_data.empty()) return true;

    CfiShadowRange shadow;
    if (!find_cfi_shadow(&shadow)) return false;

    const uintptr_t dst = saved.dst_addr;
    const size_t byte_len = saved.shadow_data.size();
    if (byte_len > UINTPTR_MAX - dst) return false;
    const uintptr_t dst_end = dst + byte_len;
    if (dst < shadow.start || dst_end > shadow.end) {
        LOGE("cfi-shadow: restore target outside shadow map");
        return false;
    }

    const size_t pg = page_size();
    const uintptr_t prot_start = page_down(dst, pg);
    const uintptr_t prot_end = page_up(dst_end, pg);
    for (uintptr_t page = prot_start; page < prot_end; page += pg) {
        const uintptr_t p_lo = std::max(dst, page);
        const uintptr_t p_hi = std::min(dst_end, page + pg);
        const size_t chunk_len = p_hi - p_lo;
        const uint8_t *src_bytes = saved.shadow_data.data() + (p_lo - dst);
        const int orig_prot = span_prot_at(shadow, page);

        if ((orig_prot & PROT_READ) == 0) {
            // Never promote untouched PROT_NONE shadow pages when restoring all-zero bytes.
            if (is_all_zero_bytes(src_bytes, chunk_len)) continue;
            if (mprotect(reinterpret_cast<void *>(page), pg, PROT_READ | PROT_WRITE) != 0) {
                LOGE("cfi-shadow: restore make writable failed");
                return false;
            }
            memcpy(reinterpret_cast<void *>(p_lo), src_bytes, chunk_len);
            if (mprotect(reinterpret_cast<void *>(page), pg, PROT_READ) != 0) {
                LOGE("cfi-shadow: restore protection failed");
                return false;
            }
            continue;
        }

        if (memcmp(reinterpret_cast<const void *>(p_lo), src_bytes, chunk_len) == 0) continue;

        const bool need_mprotect = (orig_prot & PROT_WRITE) == 0;
        if (need_mprotect &&
            mprotect(reinterpret_cast<void *>(page), pg, orig_prot | PROT_WRITE) != 0) {
            LOGE("cfi-shadow: restore make writable failed");
            return false;
        }
        memcpy(reinterpret_cast<void *>(p_lo), src_bytes, chunk_len);
        if (need_mprotect &&
            mprotect(reinterpret_cast<void *>(page), pg, orig_prot) != 0) {
            LOGE("cfi-shadow: restore protection failed");
            return false;
        }
    }

    LOGV("cfi-shadow: restored %zu bytes at %p", byte_len, reinterpret_cast<void *>(dst));
    return true;
}

void register_cfi_unchecked(uintptr_t base, size_t size) {
    if (base == 0 || size == 0 || size - 1 > UINTPTR_MAX - base) return;

    auto &table = get_or_create_cfi_ref_table();
    std::lock_guard<std::mutex> lk(table.lock);

    CfiShadowRange shadow;
    if (!find_cfi_shadow(&shadow)) return;  // device/process without cross-DSO CFI

    const uintptr_t end = base + size - 1;
    const uintptr_t dst = shadow.start + cfi_shadow_offset(base);
    const uintptr_t dst_end = shadow.start + cfi_shadow_offset(end) + kCfiShadowEntrySize;
    if (dst < shadow.start || dst_end > shadow.end || dst_end <= dst) {
        LOGE("cfi-shadow: module range outside shadow map");
        return;
    }

    const size_t pg = page_size();
    const uintptr_t prot_start = page_down(dst, pg);
    const uintptr_t prot_end = page_up(dst_end, pg);
    int total_changed = 0;
    std::vector<uintptr_t> flipped;

    for (uintptr_t page = prot_start; page < prot_end; page += pg) {
        const uintptr_t p_lo = std::max(dst, page);
        const uintptr_t p_hi = std::min(dst_end, page + pg);
        const uintptr_t g_lo = (p_lo - shadow.start) >> 1;
        const uintptr_t g_hi = ((p_hi - shadow.start) >> 1) - 1;
        const int orig_prot = span_prot_at(shadow, page);

        bool needs_write = (orig_prot & PROT_READ) == 0;
        if (!needs_write) {
            for (uintptr_t p = p_lo; p < p_hi; p += kCfiShadowEntrySize) {
                if (*reinterpret_cast<const uint16_t *>(p) == linker::kCfiInvalidShadow) {
                    needs_write = true;
                    break;
                }
            }
        }

        flipped.clear();
        if (needs_write) {
            const int write_prot = ((orig_prot & PROT_READ) != 0 ? orig_prot : PROT_READ) | PROT_WRITE;
            const int final_prot = (orig_prot & PROT_READ) != 0 ? orig_prot : PROT_READ;
            const bool need_mprotect = (orig_prot & (PROT_READ | PROT_WRITE)) != (PROT_READ | PROT_WRITE);
            if (need_mprotect &&
                mprotect(reinterpret_cast<void *>(page), pg, write_prot) != 0) {
                LOGE("cfi-shadow: make writable failed");
                continue;
            }

            const uintptr_t chunk_base = std::max(base, g_lo << kCfiShadowGranularity);
            const uintptr_t chunk_end_incl =
                std::min(end, (g_hi << kCfiShadowGranularity) | (linker::kCfiGranuleSize - 1));
            const size_t chunk_size = (chunk_end_incl - chunk_base) + 1;
            total_changed +=
                linker::CfiMarkUncheckedRange(shadow.start, shadow.end, chunk_base, chunk_size, &flipped);

            if (need_mprotect) {
                static_cast<void>(mprotect(reinterpret_cast<void *>(page), pg, final_prot));
            }
        }

        for (uintptr_t g = g_lo; g <= g_hi; ++g) {
            if (std::binary_search(flipped.begin(), flipped.end(), g)) {
                table.increment_or_insert(g);
            } else {
                table.increment_if_present(g);
            }
            if (g == UINTPTR_MAX) break;
        }
    }

    LOGV("cfi-shadow: marked %d granule(s) unchecked for [%p, %p]", total_changed,
         reinterpret_cast<void *>(base), reinterpret_cast<void *>(base + size));
}

void unregister_cfi_unchecked(uintptr_t base, size_t size) {
    if (base == 0 || size == 0 || size - 1 > UINTPTR_MAX - base) return;
    auto *table = try_get_cfi_ref_table();
    if (table == nullptr) return;

    std::vector<AddrSpan> runtime_spans;
    collect_active_runtime_spans(base, size, runtime_spans);

    const uintptr_t first_granule = base >> kCfiShadowGranularity;
    const uintptr_t last_granule = (base + size - 1) >> kCfiShadowGranularity;
    std::lock_guard<std::mutex> lk(table->lock);
    std::vector<uintptr_t> candidates;
    table->decrement_range_and_collect_zero(first_granule, last_granule, candidates);
    clear_safe_cfi_granules_locked(base, size, std::move(candidates), runtime_spans, table);
}

void clear_cfi_shadow_for_unmap(uintptr_t base, size_t size) {
    if (base == 0 || size == 0 || size - 1 > UINTPTR_MAX - base) return;

    std::vector<AddrSpan> runtime_spans;
    collect_active_runtime_spans(base, size, runtime_spans);

    const uintptr_t first_granule = base >> kCfiShadowGranularity;
    const uintptr_t last_granule = (base + size - 1) >> kCfiShadowGranularity;
    std::vector<uintptr_t> candidates;
    if (last_granule >= first_granule) {
        candidates.reserve(static_cast<size_t>(last_granule - first_granule) + 1);
        for (uintptr_t g = first_granule; g <= last_granule; ++g) {
            candidates.push_back(g);
            if (g == UINTPTR_MAX) break;
        }
    }

    if (auto *table = try_get_cfi_ref_table()) {
        std::lock_guard<std::mutex> lk(table->lock);
        clear_safe_cfi_granules_locked(base, size, std::move(candidates), runtime_spans, table);
    } else {
        clear_safe_cfi_granules_locked(base, size, std::move(candidates), runtime_spans, nullptr);
    }
}

struct MapRange {
    uintptr_t start = 0;
    uintptr_t end = 0;
    int prot = 0;
};

static int anonymize_ranges(const MapRange *ranges, int nr, bool clear_write_permission = false) {
    int done = 0;
    for (int i = 0; i < nr; ++i) {
        size_t size = ranges[i].end - ranges[i].start;
        if (size == 0) continue;
        void *addr = reinterpret_cast<void *>(ranges[i].start);

        // Final protection the target address should have once this call returns —
        // ranges[i].prot, minus the write bit when this range is RWX and the caller
        // asked to drop it (see below). Computed once so it can be applied to the
        // scratch copy BEFORE the mremap swap: the target then goes straight from its
        // old protection to this exact final one, with no intermediate state. An
        // earlier version of this function instead mmap'd the copy with every bit the
        // target would ever need (so an executable range's copy was RWX from the
        // start) and only narrowed it down with a *second* mprotect AFTER the mremap —
        // which left every executable range briefly simultaneously writable and
        // executable (W+X) for the few instructions between the swap and that
        // follow-up call. v2.4 never had this window; match it.
        const bool was_rwx = (ranges[i].prot & (PROT_READ | PROT_WRITE | PROT_EXEC)) ==
                            (PROT_READ | PROT_WRITE | PROT_EXEC);
        const int final_prot = (clear_write_permission && was_rwx)
                                   ? (ranges[i].prot & ~PROT_WRITE)
                                   : ranges[i].prot;

        // The scratch copy only needs RW to receive the memcpy below.
        void *copy = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
        if (copy == MAP_FAILED) {
            LOGV("maps-spoof: mmap preflight failed for [%p, %p]", addr,
                 reinterpret_cast<void *>(ranges[i].end));
            continue;
        }

        bool added_read = (ranges[i].prot & PROT_READ) == 0;
        if (added_read && mprotect(addr, size, ranges[i].prot | PROT_READ) != 0) {
            PLOGE("maps-spoof: make source readable failed [%p, %p]", addr,
                  reinterpret_cast<void *>(ranges[i].end));
            munmap(copy, size);
            continue;
        }

        memcpy(copy, addr, size);

        if (added_read && mprotect(addr, size, ranges[i].prot) != 0) {
            PLOGE("maps-spoof: restore source protection failed [%p, %p]", addr,
                  reinterpret_cast<void *>(ranges[i].end));
            munmap(copy, size);
            continue;
        }

        // Apply the target's final permissions to the copy now, while it is still at
        // its own, harmless address — an execmem denial on an executable range
        // surfaces here, before the original mapping at `addr` is touched at all, same
        // safety property as the old preflight-on-mmap approach but without ever
        // creating an RWX mapping to get there. This also folds in the optional
        // write-bit drop: scoped to exactly the range this call already matched and is
        // about to anonymize anyway — never a fresh scan of /proc/self/maps for "any
        // RWX entry", which would also catch other subsystems' legitimate RWX mappings
        // (e.g. ART's JIT cache, a GPU shader compiler cache) that happen to exist in
        // this process and have nothing to do with our module. Downgrading one of
        // those breaks its owner the next time it writes to memory it still believes
        // is writable.
        if (ranges[i].prot & PROT_EXEC) {
            // Flush the newly copied pages to PoU before mprotect/mremap publishes them
            // at `addr`, eliminating any brief window where another thread could fetch
            // stale data before the post-mremap VA invalidation completes.
            __builtin___clear_cache(reinterpret_cast<char *>(copy),
                                    reinterpret_cast<char *>(copy) + size);
        }

        if (mprotect(copy, size, final_prot) != 0) {
            PLOGE("maps-spoof: set replacement permissions failed [%p, %p]", addr,
                  reinterpret_cast<void *>(ranges[i].end));
            munmap(copy, size);
            continue;
        }

        if (mremap(copy, size, size, MREMAP_MAYMOVE | MREMAP_FIXED, addr) == MAP_FAILED) {
            PLOGE("maps-spoof: mremap failed [%p, %p]", addr,
                  reinterpret_cast<void *>(ranges[i].end));
            munmap(copy, size);
            continue;
        }
        if (final_prot != ranges[i].prot) {
            LOGV("maps-spoof: cleared write permission for [%p, %p]", addr,
                 reinterpret_cast<void *>(ranges[i].end));
        }

        // Clear VMA anon name to make it pure anonymous (path in /proc/self/maps becomes empty).
        // Avoid setting "dalvik-DEX data", which is an immediate detection on executable pages.
        prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, addr, size, nullptr);

        if (ranges[i].prot & PROT_EXEC) {
            __builtin___clear_cache(reinterpret_cast<char *>(addr),
                                    reinterpret_cast<char *>(ranges[i].start + size));
        }

        ++done;
    }
    return done;
}

struct LoadedObjectScan {
    uintptr_t address = 0;
    MapRange ranges[64]{};
    int count = 0;
};

static void add_loaded_range(LoadedObjectScan *scan, uintptr_t start, uintptr_t end, int prot) {
    if (scan->count >= static_cast<int>(std::size(scan->ranges)) || end <= start) return;
    scan->ranges[scan->count++] = {start, end, prot};
}

static int collect_loaded_object(dl_phdr_info *info, size_t, void *data) {
    auto *scan = static_cast<LoadedObjectScan *>(data);
    const size_t pg = page_size();
    if (pg == 0) return 0;

    bool contains = false;
    for (size_t i = 0; i < info->dlpi_phnum; ++i) {
        const ElfW(Phdr) &ph = info->dlpi_phdr[i];
        if (ph.p_type != PT_LOAD) continue;
        uintptr_t start = elf_runtime_address(info->dlpi_addr, ph.p_vaddr);
        if (ph.p_memsz > UINTPTR_MAX - start) continue;
        if (scan->address >= start && scan->address < start + ph.p_memsz) {
            contains = true;
            break;
        }
    }
    if (!contains) return 0;

    uintptr_t relro_start = 0;
    uintptr_t relro_end = 0;
    for (size_t i = 0; i < info->dlpi_phnum; ++i) {
        const ElfW(Phdr) &ph = info->dlpi_phdr[i];
        if (ph.p_type != PT_GNU_RELRO) continue;
        uintptr_t start = elf_runtime_address(info->dlpi_addr, ph.p_vaddr);
        if (ph.p_memsz > UINTPTR_MAX - start ||
            start + ph.p_memsz > UINTPTR_MAX - (pg - 1))
            continue;
        relro_start = page_down(start, pg);
        relro_end = page_up(start + ph.p_memsz, pg);
        break;
    }

    for (size_t i = 0; i < info->dlpi_phnum; ++i) {
        const ElfW(Phdr) &ph = info->dlpi_phdr[i];
        if (ph.p_type != PT_LOAD || ph.p_filesz == 0) continue;
        uintptr_t file_start = elf_runtime_address(info->dlpi_addr, ph.p_vaddr);
        if (ph.p_filesz > UINTPTR_MAX - file_start ||
            file_start + ph.p_filesz > UINTPTR_MAX - (pg - 1))
            continue;
        uintptr_t start = page_down(file_start, pg);
        uintptr_t end = page_up(file_start + ph.p_filesz, pg);
        int prot = (ph.p_flags & PF_R ? PROT_READ : 0) |
                   (ph.p_flags & PF_W ? PROT_WRITE : 0) |
                   (ph.p_flags & PF_X ? PROT_EXEC : 0);

        uintptr_t protected_start = std::max(start, relro_start);
        uintptr_t protected_end = std::min(end, relro_end);
        if (relro_end <= relro_start || protected_end <= protected_start) {
            add_loaded_range(scan, start, end, prot);
            continue;
        }
        add_loaded_range(scan, start, protected_start, prot);
        add_loaded_range(scan, protected_start, protected_end, prot & ~PROT_WRITE);
        add_loaded_range(scan, protected_end, end, prot);
    }
    return 1;
}

static int normalize_loaded_ranges(MapRange *ranges, int count) {
    std::sort(ranges, ranges + count, [](const MapRange &a, const MapRange &b) {
        return a.start < b.start || (a.start == b.start && a.end < b.end);
    });
    int output = 0;
    for (int i = 0; i < count; ++i) {
        MapRange range = ranges[i];
        if (output > 0 && range.start < ranges[output - 1].end)
            range.start = ranges[output - 1].end;
        if (range.end <= range.start)
            continue;
        if (output > 0 && ranges[output - 1].end == range.start &&
            ranges[output - 1].prot == range.prot) {
            ranges[output - 1].end = range.end;
            continue;
        }
        ranges[output++] = range;
    }
    return output;
}

int spoof_loaded_object_maps(uintptr_t address, bool private_only) {
    (void) private_only;
    if (address == 0) return 0;
#if defined(__arm__)
    address &= ~static_cast<uintptr_t>(1);
#endif
    LoadedObjectScan scan;
    scan.address = address;
    if (dl_iterate_phdr(collect_loaded_object, &scan) == 0 || scan.count == 0)
        return 0;
    scan.count = normalize_loaded_ranges(scan.ranges, scan.count);
    int done = anonymize_ranges(scan.ranges, scan.count);
    LOGV("maps-spoof: anonymized %d/%d loaded-object segment(s) for addr %p", done,
         scan.count, reinterpret_cast<void *>(address));
    return done;
}

int spoof_fd_maps(int fd, bool private_only) {
    struct stat st{};
    if (fd < 0 || fstat(fd, &st) != 0) return 0;

    MapRange ranges[64];
    int nr = 0;
    {
        std::array<char, 4096> io_buf{};
        ScopedWipe wipe_io(io_buf);
        FILE *fp = fopen("/proc/self/maps", "re");
        if (fp == nullptr) return 0;
        setvbuf(fp, io_buf.data(), _IOFBF, io_buf.size());
        char line[512];
        ScopedWipe wipe_line(line);
        while (nr < 64 && fgets(line, sizeof(line), fp) != nullptr) {
            if (strchr(line, '\n') == nullptr) {
                int ch = 0;
                while ((ch = fgetc(fp)) != '\n' && ch != EOF) {
                }
            }
            unsigned long start = 0, end = 0;
            unsigned int dev_major = 0, dev_minor = 0;
            unsigned long inode = 0;
            char perms[5] = {};
            if (sscanf(line, "%lx-%lx %4s %*s %x:%x %lu", &start, &end, perms,
                       &dev_major, &dev_minor, &inode) != 6)
                continue;
            if (makedev(dev_major, dev_minor) != st.st_dev ||
                static_cast<ino_t>(inode) != st.st_ino)
                continue;
            if (private_only && perms[3] != 'p')
                continue;
            int prot = (perms[0] == 'r' ? PROT_READ : 0) |
                       (perms[1] == 'w' ? PROT_WRITE : 0) |
                       (perms[2] == 'x' ? PROT_EXEC : 0);
            ranges[nr++] = {start, end, prot};
        }
        fclose(fp);
    }

    int done = anonymize_ranges(ranges, nr);
    LOGV("maps-spoof: anonymized %d/%d segment(s) for fd=%d", done, nr, fd);
    return done;
}

int spoof_virtual_maps(const char *path_substr, bool private_only, bool clear_write_permission) {
    if (path_substr == nullptr || path_substr[0] == '\0') return 0;
    MapRange ranges[64];
    int nr = 0;

    {
        std::array<char, 4096> io_buf{};
        ScopedWipe wipe_io(io_buf);
        FILE *fp = fopen("/proc/self/maps", "re");
        if (fp == nullptr) return 0;
        setvbuf(fp, io_buf.data(), _IOFBF, io_buf.size());
        char line[512];
        ScopedWipe wipe_line(line);
        while (nr < 64 && fgets(line, sizeof(line), fp) != nullptr) {
            if (strchr(line, '\n') == nullptr) {
                int ch = 0;
                while ((ch = fgetc(fp)) != '\n' && ch != EOF) {
                }
            }
            if (strstr(line, path_substr) == nullptr) continue;
            unsigned long start = 0, end = 0;
            char perms[5] = {};
            if (sscanf(line, "%lx-%lx %4s", &start, &end, perms) != 3) continue;
            if (private_only && perms[3] != 'p') continue;
            int prot = (perms[0] == 'r' ? PROT_READ : 0) |
                       (perms[1] == 'w' ? PROT_WRITE : 0) |
                       (perms[2] == 'x' ? PROT_EXEC : 0);
            ranges[nr++] = {start, end, prot};
        }
        fclose(fp);
    }

    int done = anonymize_ranges(ranges, nr, clear_write_permission);
    LOGV("maps-spoof: anonymized %d/%d segment(s) matching '%s'", done, nr, path_substr);
    return done;
}

void spoof_self_library_maps(bool clear_write_permission) {
    char name_buf[kSelfLibraryName.size()];
    auto name = kSelfLibraryName.decode(name_buf);
    spoof_virtual_maps(name.data(), /*private_only=*/true, clear_write_permission);
    wipe_buffer(name_buf);
}


void spoof_module_maps(bool clear_write_permission) {
    // clear_write_permission is forwarded straight into the same anonymize pass that already
    // matched these paths, so the write bit is only ever dropped from a range we just verified
    // is actually one of our module's own (memfd-derived) mappings — never from a fresh,
    // unscoped /proc/self/maps rescan for "any RWX entry", which would also catch other
    // subsystems' legitimate RWX mappings that happen to exist in this process (ART's JIT
    // cache, a GPU shader compiler cache, ...) and have nothing to do with our module.
    constexpr std::array paths{
        kZygiskModuleMapsPrefix,
        kZnModuleMapsPrefix,
        kZygiskModuleFallbackMapsPrefix,
        kZnModuleFallbackMapsPrefix,
    };
    for (const char *path : paths) {
        spoof_virtual_maps(path, /*private_only=*/true, clear_write_permission);
    }
}

void spoof_zygote_fossil(char *search_from, char *search_to, const char *anchor) {
    Fossil::MountArgv suspicious_fossil = Fossil::MountArgv::find(search_from, search_to);
    if (!suspicious_fossil.isValid()) {
        LOGV("no valid fossil found on the stack");
        return;
    }
    suspicious_fossil.dump("current fossil");

    if (suspicious_fossil.getTarget().find(anchor) != std::string::npos) {
        LOGV("stack fossil appears to be the legitimate 'ref_profiles' entry");
        return;
    }

    auto wipe_mount_entry = [](Fossil::MountInfoEntry &entry) noexcept {
        wipe_buffer(entry.target);
        wipe_buffer(entry.filesystem_type);
        wipe_buffer(entry.source);
        wipe_buffer(entry.mount_options);
    };

    auto mount_entries = Fossil::parseMountInfo();
    struct ScopedMountEntriesWipe {
        std::vector<Fossil::MountInfoEntry> &entries;
        decltype(wipe_mount_entry) &wipe_fn;
        ~ScopedMountEntriesWipe() noexcept {
            for (auto &e : entries) wipe_fn(e);
            entries.clear();
            entries.shrink_to_fit();
        }
    } wipe_entries{mount_entries, wipe_mount_entry};

    std::optional<Fossil::MountInfoEntry> clean_template_opt;
    struct ScopedOptEntryWipe {
        std::optional<Fossil::MountInfoEntry> &opt;
        decltype(wipe_mount_entry) &wipe_fn;
        ~ScopedOptEntryWipe() noexcept {
            if (opt) wipe_fn(*opt);
        }
    } wipe_template{clean_template_opt, wipe_mount_entry};

    for (size_t i = 1; i < mount_entries.size(); ++i) {
        if (mount_entries[i - 1].target.find(anchor) != std::string::npos &&
            mount_entries[i].is_suspicious) {
            clean_template_opt = mount_entries[i - 1];
            break;
        }
    }
    if (!clean_template_opt) {
        LOGV("no suspicious mount was found in mountinfo to identify a template");
        return;
    }
    const Fossil::MountInfoEntry &clean_entry = *clean_template_opt;
    LOGV("using preceding entry as the clean spoof template: '%s'", clean_entry.target.c_str());

    Fossil::MountInfoEntry bounded_entry = clean_entry;
    struct ScopedBoundedWipe {
        Fossil::MountInfoEntry &entry;
        decltype(wipe_mount_entry) &wipe_fn;
        ~ScopedBoundedWipe() noexcept { wipe_fn(entry); }
    } wipe_bounded{bounded_entry, wipe_mount_entry};
    const size_t available_slot = suspicious_fossil.getFossilSize() + suspicious_fossil.getRemnantSize();
    const size_t max_until_end = static_cast<size_t>(search_to - suspicious_fossil.getStartAddress());
    const size_t max_capacity = std::min(available_slot, max_until_end);

    Fossil::MountArgv clean_fossil_to_write(bounded_entry, suspicious_fossil.getStartAddress(),
                                            suspicious_fossil.getBaseFlags());
    if (clean_fossil_to_write.getFossilSize() > max_capacity) {
        wipe_buffer(bounded_entry.mount_options);
        bounded_entry.mount_options = "rw,seclabel,relatime";
        clean_fossil_to_write = Fossil::MountArgv(bounded_entry, suspicious_fossil.getStartAddress(),
                                                  suspicious_fossil.getBaseFlags());
    }

    suspicious_fossil.cleanMemory();
    if (clean_fossil_to_write.getFossilSize() <= max_capacity) {
        clean_fossil_to_write.dump("spoofed fossil");
        clean_fossil_to_write.writeToMemory();
    } else {
        LOGW("spoofed fossil (%zu bytes) exceeds stack slot (%zu bytes), zeroed suspicious fossil only",
             clean_fossil_to_write.getFossilSize(), max_capacity);
    }
}
