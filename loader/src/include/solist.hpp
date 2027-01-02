#pragma once

#include <sys/mman.h>

#include <cstddef>
#include <string>

#include "elf_parser.hpp"
#include "linker_soinfo.h"

namespace Linker {
class SoInfoWrapper {
public:
    inline static size_t field_base_offset = soinfo::get_base_offset();
    inline static size_t field_size_offset = soinfo::get_size_offset();
    inline static size_t field_next_offset = soinfo::get_next_offset();
    inline static size_t field_constructor_called_offset = soinfo::get_constructors_called_offset();
    inline static size_t field_realpath_offset = soinfo::get_realpath_offset();

    inline static const char *(*get_realpath_sym)(SoInfoWrapper *) = nullptr;
    inline static void (*soinfo_free)(SoInfoWrapper *) = nullptr;
    inline static void (*soinfo_unload)(SoInfoWrapper *) = nullptr;

    inline uintptr_t getBase() {
        return *reinterpret_cast<uintptr_t *>(reinterpret_cast<uintptr_t>(this) +
                                              field_base_offset);
    }

    inline size_t getSize() {
        return *reinterpret_cast<size_t *>(reinterpret_cast<uintptr_t>(this) + field_size_offset);
    }

    inline SoInfoWrapper *getNext() {
        return *reinterpret_cast<SoInfoWrapper **>(reinterpret_cast<uintptr_t>(this) +
                                                   field_next_offset);
    }

    inline bool getConstructorCalled() {
        return *reinterpret_cast<bool *>(reinterpret_cast<uintptr_t>(this) +
                                         field_constructor_called_offset);
    }

    inline const char *getPath() {
        if (get_realpath_sym) return get_realpath_sym(this);

        return (reinterpret_cast<std::string *>(reinterpret_cast<uintptr_t>(this) +
                                                field_realpath_offset))
            ->c_str();
    }

    void setSize(size_t size) {
        *reinterpret_cast<size_t *>(reinterpret_cast<uintptr_t>(this) + field_size_offset) = size;
    }

    void setNext(SoInfoWrapper *info) {
        *reinterpret_cast<SoInfoWrapper **>(reinterpret_cast<uintptr_t>(this) + field_next_offset) =
            info;
    }

    void setConstructorCalled(bool called) {
        *reinterpret_cast<bool *>(reinterpret_cast<uintptr_t>(this) +
                                  field_constructor_called_offset) = called;
    }
};

class ProtectedDataGuard {
public:
    ProtectedDataGuard() {
        if (ctor != nullptr) {
            (this->*ctor)();
        } else if (ref_count != nullptr && protect_data != nullptr) {
            if ((*ref_count)++ == 0) {
                (this->*protect_data)(PROT_READ | PROT_WRITE);
            }
        }
    }

    ~ProtectedDataGuard() {
        if (dtor != nullptr) {
            (this->*dtor)();
        } else if (ref_count != nullptr && protect_data != nullptr) {
            if (*ref_count > 0 && --(*ref_count) == 0) {
                (this->*protect_data)(PROT_READ);
            }
        }
    }

    static bool setup(const ElfParser::ElfImage &linker) {
        ctor = nullptr;
        dtor = nullptr;
        ref_count = nullptr;
        protect_data = nullptr;

        ctor = resolveMemFunc<FuncType>(linker, "__dl__ZN18ProtectedDataGuardC2Ev",
                                        "__dl__ZN18ProtectedDataGuardC1Ev");
        dtor = resolveMemFunc<FuncType>(linker, "__dl__ZN18ProtectedDataGuardD2Ev",
                                        "__dl__ZN18ProtectedDataGuardD1Ev");

        if (ctor == nullptr || dtor == nullptr) {
            ref_count = ElfParser::findDirectSymbol<size_t>(
                linker, "__dl__ZN18ProtectedDataGuard10ref_count_E");
            protect_data = resolveMemFunc<ProtectFuncType>(
                linker, "__dl__ZN18ProtectedDataGuard12protect_dataEi", nullptr);
        }

        const bool fallback_ready = (ref_count != nullptr && protect_data != nullptr);
        const bool ok = (ctor != nullptr || fallback_ready) && (dtor != nullptr || fallback_ready);
        if (!ok) {
            ctor = nullptr;
            dtor = nullptr;
            ref_count = nullptr;
            protect_data = nullptr;
        }
        return ok;
    }

    ProtectedDataGuard(const ProtectedDataGuard &) = delete;

    void operator=(const ProtectedDataGuard &) = delete;

private:
    using FuncType = void (ProtectedDataGuard::*)();
    using ProtectFuncType = void (ProtectedDataGuard::*)(int);

    template <typename T>
    union MemFunc {
        T f;

        struct {
            void *p;
            std::ptrdiff_t adj;
        } data;
    };

    template <typename T>
    static T resolveMemFunc(const ElfParser::ElfImage &linker, const char *primary,
                            const char *fallback) {
        auto addr = linker.findSymbolAddress(primary);
        if (!addr && fallback != nullptr) {
            addr = linker.findSymbolAddress(fallback);
        }

        return addr ? MemFunc<T>{.data = {.p = reinterpret_cast<void *>(addr), .adj = 0}}.f
                    : nullptr;
    }

    inline static FuncType ctor = nullptr;
    inline static FuncType dtor = nullptr;
    inline static size_t *ref_count = nullptr;
    inline static ProtectFuncType protect_data = nullptr;
};

struct HeuristicOffsets {
    size_t base_offset = 0;
    size_t size_offset = 0;
    size_t next_offset = 0;
    size_t constructor_called_offset = 0;
    size_t realpath_offset = 0;
    bool realpath_found = false;
};

constexpr size_t size_block_range = 1024;
constexpr size_t size_maximal = 0x4000000;
constexpr size_t size_minimal = 0x1000;

bool initialize();
bool findHeuristicOffsets(const SoInfoWrapper *somain, const SoInfoWrapper *solinker,
                          const SoInfoWrapper *vdso, std::string_view linker_name,
                          uintptr_t linker_load_bias, bool need_realpath_offset,
                          HeuristicOffsets &offsets);
bool dropSoPath(const char *target_path, bool unload, uintptr_t *out_base = nullptr,
                size_t *out_size = nullptr);

void dumpSoPath(const char *needle, const char *when);
void resetCounters(size_t load, size_t unload);

}  // namespace Linker
