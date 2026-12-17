#include "solist.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <vector>

#include "logging.hpp"
#include "zygisk.hpp"

namespace Linker {

namespace {
bool g_initialized = false;
SoInfoWrapper *g_solinker = nullptr;
SoInfoWrapper *g_somain = nullptr;
uint64_t *g_module_load_counter = nullptr;
uint64_t *g_module_unload_counter = nullptr;

// Matches exact symbol name or a compiler-generated dot-suffixed variant (e.g. `.llvm.<hash>`),
// refusing unrelated overloads that share the same mangled prefix.
std::string_view findLinkerSymbolName(const ElfParser::ElfImage &linker, std::string_view base) {
    const auto name = linker.findSymbolNameByPrefix(base);
    if (name.empty()) return "";
    if (name.size() == base.size() || name[base.size()] == '.') return name;
    return "";
}

template <typename T>
auto findDirectLinkerSymbol(const ElfParser::ElfImage &linker, std::string_view base) {
    const auto name = findLinkerSymbolName(linker, base);
    return ElfParser::findDirectSymbol<T>(linker, name.empty() ? base : name);
}

template <typename T>
T *resolveLinkerSymbolPointer(const ElfParser::ElfImage &linker, std::string_view base) {
    const auto name = findLinkerSymbolName(linker, base);
    return ElfParser::resolveSymbolPointer<T>(linker, name.empty() ? base : name);
}

bool isLinked(const SoInfoWrapper *target) {
    for (auto *iter = g_solinker; iter; iter = iter->getNext()) {
        if (iter == target) return true;
    }
    return false;
}
}  // namespace

bool initialize() {
    if (g_initialized) return true;

    ElfParser::ElfImage linker("/linker");
    if (!linker.isValid()) {
        LOGE("failed to open linker ELF image");
        return false;
    }
    if (!ProtectedDataGuard::setup(linker)) {
        LOGE("failed to resolve ProtectedDataGuard symbols");
        return false;
    }
    LOGV("found symbol ProtectedDataGuard");

    // Resolve each file-static linker symbol independently: ThinLTO only appends
    // `.llvm.<hash>` to symbols promoted across modules, so somain, solinker, vdso,
    // and the counters do not necessarily share the same suffix.
    auto *local_somain = resolveLinkerSymbolPointer<SoInfoWrapper>(linker, "__dl__ZL6somain");
    if (local_somain == nullptr) {
        LOGE("failed to resolve somain symbol");
        return false;
    }
    LOGV("found symbol somain at %p", local_somain);

    auto *local_solinker = resolveLinkerSymbolPointer<SoInfoWrapper>(linker, "__dl__ZL8solinker");
    if (local_solinker == nullptr) {
        // For SDK < 36 (Android 16), the linker binary is exposed as solist.
        local_solinker = resolveLinkerSymbolPointer<SoInfoWrapper>(linker, "__dl__ZL6solist");
        if (local_solinker == nullptr) {
            LOGE("failed to resolve solinker/solist symbol");
            return false;
        }
        LOGV("found symbol solist at %p", local_solinker);
    } else {
        LOGV("found symbol solinker at %p", local_solinker);
    }

    auto *local_vdso = resolveLinkerSymbolPointer<SoInfoWrapper>(linker, "__dl__ZL4vdso");
    if (local_vdso != nullptr) LOGV("found symbol vdso at %p", local_vdso);

    auto local_get_realpath = findDirectLinkerSymbol<decltype(SoInfoWrapper::get_realpath_sym)>(
        linker, "__dl__ZNK6soinfo12get_realpathEv");
    if (local_get_realpath != nullptr) LOGV("found symbol get_realpath_sym");

    auto local_soinfo_free = findDirectLinkerSymbol<decltype(SoInfoWrapper::soinfo_free)>(
        linker, "__dl__ZL11soinfo_freeP6soinfo");
    if (local_soinfo_free == nullptr) {
        LOGE("failed to resolve soinfo_free symbol");
        return false;
    }
    LOGV("found symbol soinfo_free");

    auto local_soinfo_unload = findDirectLinkerSymbol<decltype(SoInfoWrapper::soinfo_unload)>(
        linker, "__dl__ZL13soinfo_unloadP6soinfo");
    if (local_soinfo_unload == nullptr) {
        LOGE("failed to resolve soinfo_unload symbol");
        return false;
    }
    LOGV("found symbol soinfo_unload");

    auto *local_load_counter =
        findDirectLinkerSymbol<uint64_t>(linker, "__dl__ZL21g_module_load_counter");
    if (local_load_counter != nullptr) LOGV("found symbol g_module_load_counter");

    auto *local_unload_counter =
        findDirectLinkerSymbol<uint64_t>(linker, "__dl__ZL23g_module_unload_counter");
    if (local_unload_counter != nullptr) LOGV("found symbol g_module_unload_counter");

    HeuristicOffsets offsets{};
    if (!findHeuristicOffsets(local_somain, local_solinker, local_vdso, linker.getLibraryPath(),
                              linker.getLoadBias(), local_get_realpath == nullptr, offsets)) {
        LOGE("failed to find heuristic soinfo offsets");
        return false;
    }

    // Commit resolved symbols and offsets only after the full probe succeeds so a
    // failed initialization never leaves partially populated globals behind.
    SoInfoWrapper::field_base_offset = offsets.base_offset;
    SoInfoWrapper::field_size_offset = offsets.size_offset;
    SoInfoWrapper::field_next_offset = offsets.next_offset;
    SoInfoWrapper::field_constructor_called_offset = offsets.constructor_called_offset;
    if (offsets.realpath_found) {
        SoInfoWrapper::field_realpath_offset = offsets.realpath_offset;
    }
    SoInfoWrapper::get_realpath_sym = local_get_realpath;
    SoInfoWrapper::soinfo_free = local_soinfo_free;
    SoInfoWrapper::soinfo_unload = local_soinfo_unload;
    g_module_load_counter = local_load_counter;
    g_module_unload_counter = local_unload_counter;
    g_somain = local_somain;
    g_solinker = local_solinker;
    g_initialized = true;
    return true;
}

bool findHeuristicOffsets(const SoInfoWrapper *somain_si, const SoInfoWrapper *solinker_si,
                          const SoInfoWrapper *vdso_si, std::string_view linker_name,
                          uintptr_t linker_load_bias, bool need_realpath_offset,
                          HeuristicOffsets &offsets) {
    if (somain_si == nullptr || solinker_si == nullptr || linker_name.empty()) return false;

    LOGV("Offsets in header [size, next, constructor_called, realpath]: [%p, %p, %p, %p]",
         (void *) SoInfoWrapper::field_size_offset, (void *) SoInfoWrapper::field_next_offset,
         (void *) SoInfoWrapper::field_constructor_called_offset,
         (void *) SoInfoWrapper::field_realpath_offset);

    offsets = {};
    bool size_field_found = false;
    bool next_field_found = false;
    bool constructor_called_field_found = false;

    constexpr size_t kWordSize = sizeof(void *);
    constexpr size_t kMaxWords = size_block_range / kWordSize;
#if !defined(__LP64__)
    // On 32-bit Android, soinfo begins with the legacy `char old_name_[128]`
    // compatibility buffer. Skip it so ASCII tail bytes (e.g. "te\0\0" == 0x6574)
    // cannot false-match the `size` heuristic.
    constexpr size_t kStartWord = 128 / kWordSize;
#else
    constexpr size_t kStartWord = 1;
#endif
    constexpr uintptr_t kPageMask = 0xfff;
    constexpr size_t kSizeScanSpan = 0x80;
    constexpr size_t kNextScanSpan = 0x80;
    constexpr size_t kCtorScanSpan = 0x140;
    const size_t linker_realpath_size = linker_name.size();

    for (size_t i = kStartWord; i < kMaxWords; i++) {
        const size_t byte_offset = i * kWordSize;
        const auto field_of_somain = reinterpret_cast<uintptr_t>(somain_si) + byte_offset;

        if (!size_field_found) {
            if (byte_offset > kStartWord * kWordSize + kSizeScanSpan) break;
            const auto size_of_somain = *reinterpret_cast<const size_t *>(field_of_somain);
            const auto base_of_somain =
                *reinterpret_cast<const ElfW(Addr) *>(field_of_somain - sizeof(ElfW(Addr)));
            // `base` immediately precedes `size`, and both are page-aligned in bionic's
            // soinfo (phdr_table_get_load_size rounds to page boundaries).
            if (base_of_somain != 0 && (base_of_somain & kPageMask) == 0 &&
                size_of_somain >= size_minimal && size_of_somain < size_maximal &&
                (size_of_somain & kPageMask) == 0) {
                offsets.size_offset = byte_offset;
                offsets.base_offset = offsets.size_offset - sizeof(ElfW(Addr));
                LOGV("heuristic field_size_offset is %zu * %zu = %p (base at %p)", i, kWordSize,
                     reinterpret_cast<void *>(offsets.size_offset),
                     reinterpret_cast<void *>(offsets.base_offset));
                size_field_found = true;
                continue;
            }
            continue;
        }

        const auto field_of_solinker = reinterpret_cast<uintptr_t>(solinker_si) + byte_offset;

        if (!next_field_found) {
            if (byte_offset > offsets.size_offset + kNextScanSpan) break;
            const auto *next_of_solinker = *reinterpret_cast<const void *const *>(field_of_solinker);
            const auto *next_of_somain = *reinterpret_cast<const void *const *>(field_of_somain);
            // Android <= 15: solist order is solinker -> somain -> ... (solinker->next == somain).
            // Android 16+: solist order is somain -> solinker -> [vdso ->] ... so somain->next
            // is always solinker, even on 32-bit kernels without vDSO where vdso is nullptr.
            if (next_of_solinker == somain_si || next_of_somain == solinker_si ||
                (vdso_si != nullptr && next_of_solinker == vdso_si)) {
                offsets.next_offset = byte_offset;
                LOGV("heuristic field_next_offset is %zu * %zu = %p", i, kWordSize,
                     reinterpret_cast<void *>(offsets.next_offset));
                next_field_found = true;
                continue;
            }
            continue;
        }

        if (!constructor_called_field_found) {
            constexpr size_t index_gap = (sizeof(link_map) + kWordSize - 1) / kWordSize;
            if (i + index_gap >= kMaxWords || byte_offset > offsets.next_offset + kCtorScanSpan)
                break;
            const auto *link_map_head_of_solinker =
                reinterpret_cast<const link_map *>(field_of_solinker);
            const uintptr_t look_forward = field_of_solinker + index_gap * kWordSize;
            const auto *solinker_ctor = reinterpret_cast<const uint8_t *>(look_forward);
            const auto *somain_ctor = reinterpret_cast<const uint8_t *>(
                reinterpret_cast<uintptr_t>(somain_si) + (i + index_gap) * kWordSize);
            const bool addr_matches =
                linker_load_bias != 0
                    ? (static_cast<uintptr_t>(link_map_head_of_solinker->l_addr) ==
                       linker_load_bias)
                    : (link_map_head_of_solinker->l_addr != 0);
            const bool ctor_plausible =
                *solinker_ctor <= 1 && (*solinker_ctor == 1 || *somain_ctor == 1);
            // Validate l_addr before dereferencing l_name so unrelated integer fields
            // inside soinfo cannot fault in string comparison.
            if (addr_matches && ctor_plausible &&
                reinterpret_cast<uintptr_t>(link_map_head_of_solinker->l_name) >= 0x1000 &&
                linker_name == link_map_head_of_solinker->l_name) {
                offsets.constructor_called_offset = (i + index_gap) * kWordSize;
                LOGV("heuristic field_constructor_called_offset is %p [link_map_head: %p]",
                     reinterpret_cast<void *>(offsets.constructor_called_offset),
                     reinterpret_cast<void *>(byte_offset));
                constructor_called_field_found = true;
                i = i + index_gap;
                continue;
            }
            continue;
        }

        if (!need_realpath_offset) break;

        if (byte_offset + sizeof(std::string) > size_block_range) break;
        const auto *realpath_of_solinker = reinterpret_cast<const std::string *>(field_of_solinker);
        if (realpath_of_solinker->size() == linker_realpath_size &&
            linker_name == realpath_of_solinker->c_str()) {
            offsets.realpath_offset = byte_offset;
            offsets.realpath_found = true;
            LOGV("heuristic field_realpath_offset is %zu * %zu = %p", i, kWordSize,
                 reinterpret_cast<void *>(offsets.realpath_offset));
            break;
        }
    }

    return size_field_found && next_field_found && constructor_called_field_found;
}

void dumpSoPath(const char *needle, const char *when) {
    if (!g_initialized && !initialize()) return;
    size_t n = 0;
    for (auto *iter = g_solinker; iter; iter = iter->getNext()) {
        if (iter->getPath() && strstr(iter->getPath(), needle)) {
            LOGV("[%s] solist record %p size %zu for %s", when, (void *) iter, iter->getSize(),
                 iter->getPath());
            n++;
        }
    }
    LOGV("[%s] %zu record(s) matching \"%s\"", when, n, needle);
}

bool dropSoPath(const char *target_path, bool unload, uintptr_t *out_base, size_t *out_size) {
    if (!g_initialized && !initialize()) {
        LOGE("failed to initialize solist before dropping paths");
        return false;
    }

    // soinfo_free zeroes the block, so walking the list while dropping stops after the
    // first hit. Release highest block first: the allocator is LIFO, so that hands them
    // back in ascending order and the allocation sequence stays monotonic.
    std::vector<SoInfoWrapper *> targets;
    for (auto *iter = g_solinker; iter; iter = iter->getNext()) {
        if (iter->getPath() && strstr(iter->getPath(), target_path) && iter->getSize() > 0) {
            targets.push_back(iter);
        }
    }
    if (targets.empty()) return false;

    std::sort(targets.begin(), targets.end(), [](SoInfoWrapper *a, SoInfoWrapper *b) {
        return reinterpret_cast<uintptr_t>(a) > reinterpret_cast<uintptr_t>(b);
    });

    bool any_dropped = false;
    bool all_unlinked = true;

    for (auto *target : targets) {
        // A previous unload may have taken this one with it; a double unload aborts.
        if (!isLinked(target)) {
            LOGV("solist record %p went away with an earlier unload", (void *) target);
            any_dropped = true;
            continue;
        }

        Linker::ProtectedDataGuard guard;
        auto size = target->getSize();
        if (size == 0) continue;
        LOGV("dropping solist record %p for %s [size %zu, constructor_called: %d]",
             (void *) target, target->getPath(), size, target->getConstructorCalled());
        if (out_base != nullptr && *out_base == 0) *out_base = target->getBase();
        if (out_size != nullptr && *out_size == 0) *out_size = size;
        target->setSize(0);
        if (unload) {
            auto cfi_backup = backup_cfi_shadow(target->getBase(), size);
            bool was_constructed = target->getConstructorCalled();
            target->setConstructorCalled(false);
            SoInfoWrapper::soinfo_unload(target);
            if (isLinked(target)) {
                LOGW("solist record %p for %s stayed linked after soinfo_unload", (void *) target,
                     target->getPath());
                target->setConstructorCalled(was_constructed);
                target->setSize(size);
                all_unlinked = false;
            } else {
                any_dropped = true;
            }
            restore_cfi_shadow(cfi_backup);
        } else {
            SoInfoWrapper::soinfo_free(target);
            target->setSize(size);
            any_dropped = true;
        }
    }
    return any_dropped && all_unlinked;
}

void resetCounters(size_t load, size_t unload) {
    if (!g_initialized && !initialize()) {
        LOGE("failed to initialize solist before resetting counters");
        return;
    }
    if (g_module_load_counter == nullptr || g_module_unload_counter == nullptr) {
        LOGV("g_module counters not defined, skip reseting them");
        return;
    }
    auto loaded_modules = *g_module_load_counter;
    auto unloaded_modules = *g_module_unload_counter;
    if (loaded_modules >= load) {
        *g_module_load_counter = loaded_modules - load;
        LOGV("reset g_module_load_counter: [%zu -> %zu]", (size_t) loaded_modules,
             (size_t) *g_module_load_counter);
    }
    if (unloaded_modules >= unload) {
        *g_module_unload_counter = unloaded_modules - unload;
        LOGV("reset g_module_unload_counter: [%zu -> %zu]", (size_t) unloaded_modules,
             (size_t) *g_module_unload_counter);
    }
}
}  // namespace Linker
