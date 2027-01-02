#include "linker.hpp"

#include <dlfcn.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(__aarch64__)
#include <asm/hwcap.h>
#ifndef HWCAP2_BTI
#define HWCAP2_BTI (1UL << 17)
#endif
#endif

#include <algorithm>
#include <atomic>
#include <bit>
#include <cstring>
#include <memory>
#include <mutex>
#include <new>
#include <vector>

#include "elf_compat.hpp"
#include "interpose.hpp"
#include "logging.hpp"
#include "reloc_arch.hpp"
#include "relocate.hpp"

// Defined in injector/clean.cpp; registers/unregisters CFI unchecked shadow slots
// symmetrically for custom-loaded images.
void register_cfi_unchecked(uintptr_t base, size_t size);
void unregister_cfi_unchecked(uintptr_t base, size_t size);

namespace linker {

namespace {

size_t PageSize() {
    static size_t pg = []() {
        long v = sysconf(_SC_PAGESIZE);
        return v > 0 ? static_cast<size_t>(v) : 4096;
    }();
    return pg;
}

uintptr_t PageStart(uintptr_t addr, size_t pg) { return addr & ~(static_cast<uintptr_t>(pg) - 1); }
uintptr_t PageEnd(uintptr_t addr, size_t pg) { return PageStart(addr + pg - 1, pg); }

int ToProt(ElfW(Word) p_flags) {
    int prot = 0;
    if (p_flags & PF_R) prot |= PROT_READ;
    if (p_flags & PF_W) prot |= PROT_WRITE;
    if (p_flags & PF_X) prot |= PROT_EXEC;
    return prot;
}

#if defined(__aarch64__)
struct Aarch64Hwcap {
    unsigned long hwcap;
    unsigned long hwcap2;
};

Aarch64Hwcap GetAarch64Hwcap() {
    static std::atomic<bool> hwcap_cached{false};
    static std::atomic<unsigned long> cached_hwcap{0};
    static std::atomic<unsigned long> cached_hwcap2{0};
    if (!hwcap_cached.load(std::memory_order_acquire)) {
        cached_hwcap.store(getauxval(AT_HWCAP), std::memory_order_relaxed);
        cached_hwcap2.store(getauxval(AT_HWCAP2), std::memory_order_relaxed);
        hwcap_cached.store(true, std::memory_order_release);
    }
    return {cached_hwcap.load(std::memory_order_relaxed),
            cached_hwcap2.load(std::memory_order_relaxed)};
}
#endif

// Call a GNU ifunc resolver matching Bionic's per-architecture ABI.
ElfW(Addr) CallIfuncResolver(uintptr_t resolver_addr) {
#if defined(__aarch64__)
    // Match Bionic/glibc 40-byte __ifunc_arg_t (adds _hwcap3/_hwcap4 since Android 15+).
    struct Aarch64IfuncArg {
        unsigned long size;
        unsigned long hwcap;
        unsigned long hwcap2;
        unsigned long hwcap3;
        unsigned long hwcap4;
    };
    static_assert(sizeof(Aarch64IfuncArg) == 40);
    constexpr unsigned long kIfuncArgHwcap = (1ULL << 62);
    const auto [hwcap, hwcap2] = GetAarch64Hwcap();
    const Aarch64IfuncArg arg{sizeof(Aarch64IfuncArg), hwcap, hwcap2, 0, 0};
    using ResolverFn = ElfW(Addr) (*)(uint64_t, const Aarch64IfuncArg *);
    return reinterpret_cast<ResolverFn>(resolver_addr)(hwcap | kIfuncArgHwcap, &arg);
#elif defined(__arm__)
    static std::atomic<bool> hwcap_cached{false};
    static std::atomic<unsigned long> cached_hwcap{0};
    if (!hwcap_cached.load(std::memory_order_acquire)) {
        cached_hwcap.store(getauxval(AT_HWCAP), std::memory_order_relaxed);
        hwcap_cached.store(true, std::memory_order_release);
    }
    const unsigned long hwcap = cached_hwcap.load(std::memory_order_relaxed);
    using ResolverFn = ElfW(Addr) (*)(unsigned long);
    return reinterpret_cast<ResolverFn>(resolver_addr)(hwcap);
#elif defined(__riscv)
    static std::atomic<bool> hwcap_cached{false};
    static std::atomic<unsigned long> cached_hwcap{0};
    static std::atomic<void *> cached_hwprobe{nullptr};
    if (!hwcap_cached.load(std::memory_order_acquire)) {
        cached_hwcap.store(getauxval(AT_HWCAP), std::memory_order_relaxed);
        cached_hwprobe.store(dlsym(RTLD_DEFAULT, "__riscv_hwprobe"), std::memory_order_relaxed);
        hwcap_cached.store(true, std::memory_order_release);
    }
    const unsigned long hwcap = cached_hwcap.load(std::memory_order_relaxed);
    void *hwprobe = cached_hwprobe.load(std::memory_order_relaxed);
    using ResolverFn = ElfW(Addr) (*)(uint64_t, void *, void *);
    return reinterpret_cast<ResolverFn>(resolver_addr)(hwcap, hwprobe, nullptr);
#else
    return reinterpret_cast<ElfW(Addr) (*)()>(resolver_addr)();
#endif
}

uint32_t ReadU32(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

// pread the whole [off, off+len) range into `dst`, tolerating short reads.
bool PreadFull(int fd, void *dst, size_t len, off_t off) {
    auto *p = static_cast<uint8_t *>(dst);
    while (len > 0) {
        ssize_t n = pread(fd, p, len, off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;  // unexpected EOF
        p += n;
        off += n;
        len -= static_cast<size_t>(n);
    }
    return true;
}

// Heap-allocated registry of images we loaded. Keeping the mutex and vector on
// the heap (rather than inside libzygisk.so's .data/.bss VMA) ensures that
// anonymizing resident libzygisk.so via copy+mremap never tears FUTEX_PRIVATE
// waiter bits or replaces the physical page backing a contended futex.
struct ImageRegistry {
    std::mutex lock;
    std::vector<std::shared_ptr<Image>> images;
};

ImageRegistry &Registry() {
    static ImageRegistry *reg = new ImageRegistry();
    return *reg;
}

}  // namespace

bool Image::InMappedRange(uintptr_t addr, size_t len) const {
    if (map_size_ == 0 || addr < map_start_) return false;
    const uintptr_t offset = addr - map_start_;
    return offset <= map_size_ && len <= map_size_ - offset;
}

bool Image::InLoadSegment(uintptr_t addr, size_t len, ElfW(Word) req_flags) const {
    if (phdr_ == nullptr || phnum_ == 0 || !InMappedRange(addr, len)) return false;
    for (size_t i = 0; i < phnum_; ++i) {
        const auto &ph = phdr_[i];
        if (ph.p_type != PT_LOAD || ph.p_memsz == 0) continue;
        if ((ph.p_flags & req_flags) != req_flags) continue;
        if (ph.p_vaddr < min_vaddr_) continue;
        const uintptr_t seg_rel = static_cast<uintptr_t>(ph.p_vaddr - min_vaddr_);
        if (seg_rel > map_size_) continue;
        const uintptr_t seg_start = map_start_ + seg_rel;
        if (addr < seg_start) continue;
        const uintptr_t off = addr - seg_start;
        if (off <= ph.p_memsz && len <= ph.p_memsz - off) {
            return true;
        }
    }
    return false;
}

bool Image::VaddrToRuntime(ElfW(Addr) vaddr, size_t len, ElfW(Word) req_flags,
                           uintptr_t *out) const {
    if (map_size_ == 0 || vaddr < min_vaddr_) return false;
    const uintptr_t rel = static_cast<uintptr_t>(vaddr - min_vaddr_);
    if (rel > map_size_ || len > map_size_ - rel) return false;
    const uintptr_t addr = map_start_ + rel;
    if (req_flags != 0 && !InLoadSegment(addr, len, req_flags)) return false;
    if (out != nullptr) *out = addr;
    return true;
}

bool Image::IsExecutableInImage(uintptr_t addr) const {
#if defined(__arm__)
    addr &= ~uintptr_t{1};
#endif
    return InLoadSegment(addr, 1, PF_X);
}

const char *Image::StrtabString(size_t off) const {
    if (strtab_ == nullptr) return nullptr;
    const auto strtab_addr = reinterpret_cast<uintptr_t>(strtab_);
    if (!InLoadSegment(strtab_addr, 1, PF_R)) return nullptr;
    size_t max_len = strsz_;
    if (max_len == 0 && phdr_ != nullptr) {
        for (size_t i = 0; i < phnum_; ++i) {
            const auto &ph = phdr_[i];
            if (ph.p_type != PT_LOAD || ph.p_memsz == 0 || (ph.p_flags & PF_R) == 0 ||
                ph.p_vaddr < min_vaddr_) {
                continue;
            }
            const uintptr_t seg_start = map_start_ + static_cast<uintptr_t>(ph.p_vaddr - min_vaddr_);
            const uintptr_t seg_end = seg_start + ph.p_memsz;
            if (strtab_addr >= seg_start && strtab_addr < seg_end) {
                max_len = seg_end - strtab_addr;
                break;
            }
        }
    }
    if (off >= max_len) return nullptr;
    const char *s = strtab_ + off;
    if (memchr(s, '\0', max_len - off) == nullptr) return nullptr;
    return s;
}

// --------------------------------------------------------------------------
// Mapping
// --------------------------------------------------------------------------

bool Image::MapSegments(int fd, const ElfW(Ehdr) & ehdr, const std::vector<ElfW(Phdr)> &phdrs,
                        bool anonymous, LoadError *err) {
    const size_t pg = PageSize();
    constexpr size_t kMaxSegmentAlign = size_t{16} * 1024 * 1024;  // 16 MiB
    constexpr size_t kMaxImageSpan = size_t{256} * 1024 * 1024;    // 256 MiB

    struct stat st{};
    if (fstat(fd, &st) != 0 || st.st_size < static_cast<off_t>(sizeof(ElfW(Ehdr)))) {
        LOGE("linker: fstat failed or truncated ELF for %s: %s", name_.c_str(), strerror(errno));
        *err = LoadError::kError;
        return false;
    }
    const uint64_t file_size = static_cast<uint64_t>(st.st_size);

    // The reservation must honour the maximum p_align across loadable segments
    // (riscv64 ships 64 KiB-aligned segments), not just the system page size.
    size_t max_align = pg;
    uintptr_t min_vaddr = UINTPTR_MAX;
    uintptr_t max_vaddr = 0;
    bool needs_page_compat = false;
    for (const auto &ph : phdrs) {
        if (ph.p_type != PT_LOAD) continue;
        if (ph.p_memsz < ph.p_filesz) {
            LOGE("linker: invalid PT_LOAD (p_memsz < p_filesz) in %s", name_.c_str());
            *err = LoadError::kError;
            return false;
        }
        uint64_t file_end = 0;
        if (__builtin_add_overflow(static_cast<uint64_t>(ph.p_offset),
                                   static_cast<uint64_t>(ph.p_filesz), &file_end) ||
            file_end > file_size) {
            LOGE("linker: PT_LOAD file range exceeds file size in %s", name_.c_str());
            *err = LoadError::kError;
            return false;
        }
        uintptr_t seg_end = 0;
        if (__builtin_add_overflow(static_cast<uintptr_t>(ph.p_vaddr),
                                   static_cast<uintptr_t>(ph.p_memsz), &seg_end)) {
            LOGE("linker: PT_LOAD vaddr+memsz overflow in %s", name_.c_str());
            *err = LoadError::kError;
            return false;
        }
        if (ph.p_align > 1) {
            if ((ph.p_align & (ph.p_align - 1)) != 0 || ph.p_align > kMaxSegmentAlign) {
                LOGE("linker: invalid/excessive PT_LOAD p_align=0x%llx in %s",
                     static_cast<unsigned long long>(ph.p_align), name_.c_str());
                *err = LoadError::kError;
                return false;
            }
            if (ph.p_align > max_align) {
                max_align = ph.p_align;
            }
        }
        if (ph.p_vaddr < min_vaddr) min_vaddr = ph.p_vaddr;
        if (seg_end > max_vaddr) max_vaddr = seg_end;
        if (((ph.p_vaddr ^ ph.p_offset) & (pg - 1)) != 0 || (ph.p_align > 0 && ph.p_align < pg)) {
            needs_page_compat = true;
        }
    }
    if (min_vaddr == UINTPTR_MAX || max_vaddr <= min_vaddr || max_vaddr > UINTPTR_MAX - (pg - 1)) {
        LOGE("linker: no valid PT_LOAD segments in %s", name_.c_str());
        *err = LoadError::kError;
        return false;
    }

    // 16 KiB page compatibility mode: 4 KiB-aligned ELFs have p_vaddr % 16K !=
    // p_offset % 16K or segments sharing a 16 KiB page, so file-backed mmap
    // cannot place segments at their intra-page offsets. Upgrade to anonymous
    // pread mapping so every segment lands at its exact virtual offset.
    if (!anonymous && needs_page_compat) {
        LOGI("linker: %s uses sub-%zuB segment alignment; enabling page-size compat mode",
             name_.c_str(), pg);
        anonymous = true;
    }

    min_vaddr = PageStart(min_vaddr, pg);
    max_vaddr = PageEnd(max_vaddr, pg);
    size_t span = max_vaddr - min_vaddr;

    // Over-reserve by one alignment unit so we can align the base up inside the
    // reservation, then trim the slack on both sides.
    size_t reserve = 0;
    if (span == 0 || span > kMaxImageSpan ||
        __builtin_add_overflow(span, max_align, &reserve)) {
        LOGE("linker: image span %zu exceeds limit or overflows in %s", span, name_.c_str());
        *err = LoadError::kError;
        return false;
    }
    void *raw = mmap(nullptr, reserve, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (raw == MAP_FAILED) {
        LOGE("linker: reservation mmap failed for %s: %s", name_.c_str(), strerror(errno));
        *err = LoadError::kError;
        return false;
    }

    uintptr_t raw_addr = reinterpret_cast<uintptr_t>(raw);
    uintptr_t aligned = (raw_addr + max_align - 1) & ~(static_cast<uintptr_t>(max_align) - 1);
    // Trim front slack.
    if (aligned != raw_addr) munmap(raw, aligned - raw_addr);
    // Trim back slack.
    uintptr_t tail = aligned + span;
    uintptr_t raw_end = raw_addr + reserve;
    if (raw_end > tail) munmap(reinterpret_cast<void *>(tail), raw_end - tail);

    map_start_ = aligned;
    map_size_ = span;
    min_vaddr_ = min_vaddr;
    load_bias_ = aligned - min_vaddr;

    // Fill each PT_LOAD. Two strategies (see Load's `anonymous` doc):
    //   anonymous: the reservation is already private-anonymous; just make each
    //     segment writable and pread the file bytes in. .bss stays zero because
    //     anonymous pages are zero-filled, and the fd never shows in maps.
    //   file-backed: mmap each segment from `fd` (memfd), then hand-zero the
    //     .bss tail that shares the last file page.
    for (const auto &ph : phdrs) {
        if (ph.p_type != PT_LOAD || ph.p_memsz == 0) continue;

        uintptr_t seg_start = load_bias_ + PageStart(ph.p_vaddr, pg);
        uintptr_t seg_file_end = load_bias_ + ph.p_vaddr + ph.p_filesz;
        uintptr_t seg_mem_end = load_bias_ + PageEnd(ph.p_vaddr + ph.p_memsz, pg);

        if (anonymous) {
            // The reservation covers this range as PROT_NONE; open it for writing.
            if (mprotect(reinterpret_cast<void *>(seg_start), seg_mem_end - seg_start,
                         PROT_READ | PROT_WRITE) != 0) {
                LOGE("linker: segment mprotect failed for %s: %s", name_.c_str(), strerror(errno));
                *err = LoadError::kError;
                return false;
            }
            if (ph.p_filesz > 0 &&
                !PreadFull(fd, reinterpret_cast<void *>(load_bias_ + ph.p_vaddr), ph.p_filesz,
                           static_cast<off_t>(ph.p_offset))) {
                LOGE("linker: segment pread failed for %s: %s", name_.c_str(), strerror(errno));
                *err = LoadError::kError;
                return false;
            }
            continue;
        }

        // Map the file portion writable (we relocate before Protect()).
        uintptr_t file_page_end = (ph.p_filesz > 0) ? PageEnd(seg_file_end, pg) : seg_start;
        if (ph.p_filesz > 0) {
            off_t file_off = static_cast<off_t>(PageStart(ph.p_offset, pg));
            size_t len = file_page_end - seg_start;
            void *m = mmap(reinterpret_cast<void *>(seg_start), len, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_FIXED, fd, file_off);
            if (m == MAP_FAILED) {
                LOGE("linker: segment mmap failed for %s: %s", name_.c_str(), strerror(errno));
                *err = LoadError::kError;
                return false;
            }
            // Zero the .bss bytes that share the last file-backed page with
            // initialized data: everything from filesz to the end of that page.
            if (ph.p_memsz > ph.p_filesz && file_page_end > seg_file_end) {
                memset(reinterpret_cast<void *>(seg_file_end), 0, file_page_end - seg_file_end);
            }
        }

        // Remaining whole .bss pages: anonymous zero fill.
        if (seg_mem_end > file_page_end) {
            size_t bss_len = seg_mem_end - file_page_end;
            void *m = mmap(reinterpret_cast<void *>(file_page_end), bss_len,
                           PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
            if (m == MAP_FAILED) {
                LOGE("linker: bss mmap failed for %s: %s", name_.c_str(), strerror(errno));
                *err = LoadError::kError;
                return false;
            }
        }
    }

    // Locate the program headers in the mapped image (for dl_iterate_phdr).
    phnum_ = ehdr.e_phnum;
    size_t phdr_bytes = 0;
    if (__builtin_mul_overflow(phnum_, sizeof(ElfW(Phdr)), &phdr_bytes)) {
        LOGE("linker: program header size overflow in %s", name_.c_str());
        *err = LoadError::kError;
        return false;
    }
    auto vaddr_in_readable_load = [&](ElfW(Addr) vaddr, size_t len, uintptr_t *out) -> bool {
        if (vaddr < min_vaddr_) return false;
        const uintptr_t rel = static_cast<uintptr_t>(vaddr - min_vaddr_);
        if (rel > map_size_ || len > map_size_ - rel) return false;
        const uintptr_t addr = map_start_ + rel;
        for (const auto &lph : phdrs) {
            if (lph.p_type != PT_LOAD || lph.p_memsz == 0 || (lph.p_flags & PF_R) == 0) continue;
            if (vaddr >= lph.p_vaddr && vaddr - lph.p_vaddr <= lph.p_memsz &&
                len <= lph.p_memsz - (vaddr - lph.p_vaddr)) {
                *out = addr;
                return true;
            }
        }
        return false;
    };
    uintptr_t phdr_addr = 0;
    for (const auto &ph : phdrs) {
        if (ph.p_type == PT_PHDR) {
            if (vaddr_in_readable_load(ph.p_vaddr, phdr_bytes, &phdr_addr)) {
                phdr_ = reinterpret_cast<const ElfW(Phdr) *>(phdr_addr);
            }
            break;
        }
    }
    if (phdr_ == nullptr) {
        // Fall back to finding phdrs inside a PT_LOAD by file offset.
        for (const auto &ph : phdrs) {
            if (ph.p_type == PT_LOAD && ph.p_offset <= ehdr.e_phoff &&
                phdr_bytes <= ph.p_filesz && ehdr.e_phoff - ph.p_offset <= ph.p_filesz - phdr_bytes) {
                const ElfW(Addr) ph_vaddr = ph.p_vaddr + (ehdr.e_phoff - ph.p_offset);
                if (vaddr_in_readable_load(ph_vaddr, phdr_bytes, &phdr_addr)) {
                    phdr_ = reinterpret_cast<const ElfW(Phdr) *>(phdr_addr);
                    break;
                }
            }
        }
    }
    if (phdr_ == nullptr) {
        LOGE("linker: cannot locate valid mapped program headers in %s", name_.c_str());
        *err = LoadError::kError;
        return false;
    }

    // Does the module opt into AArch64 BTI? Only then may we add PROT_BTI to its
    // executable segments; doing so on a module without landing pads would fault.
    for (const auto &ph : phdrs) {
        if (ph.p_type == PT_GNU_PROPERTY) {
            uintptr_t note_addr = 0;
            if (!VaddrToRuntime(ph.p_vaddr, ph.p_memsz, PF_R, &note_addr)) {
                LOGE("linker: PT_GNU_PROPERTY out of readable PT_LOAD in %s", name_.c_str());
                *err = LoadError::kError;
                return false;
            }
            wants_bti_ = GnuPropertyNoteHasBti(reinterpret_cast<const uint8_t *>(note_addr),
                                               ph.p_memsz);
            break;
        }
    }
    return true;
}

// --------------------------------------------------------------------------
// Dynamic section
// --------------------------------------------------------------------------

bool Image::ParseDynamic(LoadError *err) {
    // Find PT_DYNAMIC from the mapped phdrs.
    const ElfW(Phdr) *dyn_ph = nullptr;
    for (size_t i = 0; i < phnum_; i++) {
        if (phdr_[i].p_type == PT_DYNAMIC) {
            dyn_ph = &phdr_[i];
            break;
        }
    }
    if (dyn_ph == nullptr || dyn_ph->p_memsz < sizeof(ElfW(Dyn))) {
        LOGE("linker: no valid PT_DYNAMIC in %s", name_.c_str());
        *err = LoadError::kError;
        return false;
    }
    uintptr_t dyn_addr = 0;
    if (!VaddrToRuntime(dyn_ph->p_vaddr, dyn_ph->p_memsz, PF_R, &dyn_addr)) {
        LOGE("linker: PT_DYNAMIC out of readable PT_LOAD in %s", name_.c_str());
        *err = LoadError::kError;
        return false;
    }
    dynamic_ = reinterpret_cast<const ElfW(Dyn) *>(dyn_addr);
    const size_t dyn_count = dyn_ph->p_memsz / sizeof(ElfW(Dyn));

    bool has_strtab = false, has_symtab = false;
    bool has_rela = false, has_rel = false, has_plt_rel = false;
    bool has_android_rel = false, has_relr = false;
    bool has_init_func = false, has_fini_func = false;
    bool has_init_array = false, has_fini_array = false;
    bool has_gnu_hash_tag = false, has_sysv_hash_tag = false;
    ElfW(Addr) strtab_vaddr = 0, symtab_vaddr = 0;
    ElfW(Addr) rela_vaddr = 0, rel_vaddr = 0, plt_rel_vaddr = 0;
    ElfW(Addr) android_rel_vaddr = 0, relr_vaddr = 0;
    ElfW(Addr) init_func_vaddr = 0, fini_func_vaddr = 0;
    ElfW(Addr) init_array_vaddr = 0, fini_array_vaddr = 0;
    ElfW(Addr) gnu_hash_vaddr = 0, sysv_hash_vaddr = 0;
    size_t plt_rel_type = 0;
    size_t syment = sizeof(ElfW(Sym));
    size_t relaent = sizeof(ElfW(Rela));
    size_t relent = sizeof(ElfW(Rel));
    size_t relrent = sizeof(ElfW(Relr));
    size_t rela_size = 0;
    size_t rel_size = 0;
    size_t relr_size = 0;
    size_t init_array_size = 0;
    size_t fini_array_size = 0;

    for (size_t di = 0; di < dyn_count && dynamic_[di].d_tag != DT_NULL; ++di) {
        const ElfW(Dyn) *d = &dynamic_[di];
        switch (d->d_tag) {
            case DT_STRTAB:
                strtab_vaddr = d->d_un.d_ptr;
                has_strtab = true;
                break;
            case DT_STRSZ:
                strsz_ = d->d_un.d_val;
                break;
            case DT_SYMTAB:
                symtab_vaddr = d->d_un.d_ptr;
                has_symtab = true;
                break;
            case DT_SYMENT:
                syment = d->d_un.d_val;
                break;
            case DT_GNU_HASH:
                gnu_hash_vaddr = d->d_un.d_ptr;
                has_gnu_hash_tag = true;
                break;
            case DT_HASH:
                sysv_hash_vaddr = d->d_un.d_ptr;
                has_sysv_hash_tag = true;
                break;
            case DT_RELA:
                rela_vaddr = d->d_un.d_ptr;
                has_rela = true;
                break;
            case DT_RELASZ:
                rela_size = d->d_un.d_val;
                break;
            case DT_RELAENT:
                relaent = d->d_un.d_val;
                break;
            case DT_REL:
                rel_vaddr = d->d_un.d_ptr;
                has_rel = true;
                break;
            case DT_RELSZ:
                rel_size = d->d_un.d_val;
                break;
            case DT_RELENT:
                relent = d->d_un.d_val;
                break;
            case DT_JMPREL:
                plt_rel_vaddr = d->d_un.d_ptr;
                has_plt_rel = true;
                break;
            case DT_PLTRELSZ:
                plt_rel_size_ = d->d_un.d_val;
                break;
            case DT_PLTREL:
                plt_rel_type = d->d_un.d_val;
                break;
            case DT_ANDROID_RELA:
            case DT_ANDROID_REL:
                android_rel_vaddr = d->d_un.d_ptr;
                android_is_rela_ = (d->d_tag == DT_ANDROID_RELA);
                has_android_rel = true;
                break;
            case DT_ANDROID_RELASZ:
            case DT_ANDROID_RELSZ:
                android_rel_size_ = d->d_un.d_val;
                break;
            case DT_RELR:
            case DT_ANDROID_RELR:
                relr_vaddr = d->d_un.d_ptr;
                has_relr = true;
                break;
            case DT_RELRSZ:
            case DT_ANDROID_RELRSZ:
                relr_size = d->d_un.d_val;
                break;
            case DT_RELRENT:
            case DT_ANDROID_RELRENT:
                relrent = d->d_un.d_val;
                break;
            case DT_INIT:
                if (d->d_un.d_ptr != 0) {
                    init_func_vaddr = d->d_un.d_ptr;
                    has_init_func = true;
                }
                break;
            case DT_FINI:
                if (d->d_un.d_ptr != 0) {
                    fini_func_vaddr = d->d_un.d_ptr;
                    has_fini_func = true;
                }
                break;
            case DT_INIT_ARRAY:
                init_array_vaddr = d->d_un.d_ptr;
                has_init_array = true;
                break;
            case DT_INIT_ARRAYSZ:
                init_array_size = d->d_un.d_val;
                break;
            case DT_FINI_ARRAY:
                fini_array_vaddr = d->d_un.d_ptr;
                has_fini_array = true;
                break;
            case DT_FINI_ARRAYSZ:
                fini_array_size = d->d_un.d_val;
                break;
            case DT_FLAGS:
                if (d->d_un.d_val & DF_BIND_NOW) bind_now_ = true;
                if (d->d_un.d_val & DF_TEXTREL) {
                    LOGW("linker: %s has DF_TEXTREL, refusing", name_.c_str());
                    *err = LoadError::kUnsupported;
                    return false;
                }
                break;
            case DT_FLAGS_1:
                if (d->d_un.d_val & DF_1_NOW) bind_now_ = true;
                break;
            case DT_TEXTREL:
                LOGW("linker: %s has DT_TEXTREL, refusing", name_.c_str());
                *err = LoadError::kUnsupported;
                return false;
            case DT_NEEDED:
                // Resolved after strtab is validated below.
                break;
            default:
                break;
        }
    }

    if (!has_strtab || !has_symtab) {
        LOGE("linker: %s missing strtab/symtab", name_.c_str());
        *err = LoadError::kError;
        return false;
    }
    uintptr_t strtab_addr = 0;
    uintptr_t symtab_addr = 0;
    if (!VaddrToRuntime(strtab_vaddr, strsz_ > 0 ? strsz_ : 1, PF_R, &strtab_addr) ||
        !VaddrToRuntime(symtab_vaddr, sizeof(ElfW(Sym)), PF_R, &symtab_addr)) {
        LOGE("linker: %s strtab/symtab out of readable PT_LOAD", name_.c_str());
        *err = LoadError::kError;
        return false;
    }
    strtab_ = reinterpret_cast<const char *>(strtab_addr);
    symtab_ = reinterpret_cast<const ElfW(Sym) *>(symtab_addr);
    if (syment != sizeof(ElfW(Sym))) {
        LOGE("linker: %s invalid DT_SYMENT=%zu", name_.c_str(), syment);
        *err = LoadError::kError;
        return false;
    }
    if (has_rela && rela_size > 0) {
        uintptr_t addr = 0;
        if (relaent != sizeof(ElfW(Rela)) || !VaddrToRuntime(rela_vaddr, rela_size, PF_R, &addr)) {
            LOGE("linker: %s invalid DT_RELA table", name_.c_str());
            *err = LoadError::kError;
            return false;
        }
        rela_ = reinterpret_cast<const ElfW(Rela) *>(addr);
        rela_count_ = rela_size / sizeof(ElfW(Rela));
    }
    if (has_rel && rel_size > 0) {
        uintptr_t addr = 0;
        if (relent != sizeof(ElfW(Rel)) || !VaddrToRuntime(rel_vaddr, rel_size, PF_R, &addr)) {
            LOGE("linker: %s invalid DT_REL table", name_.c_str());
            *err = LoadError::kError;
            return false;
        }
        rel_ = reinterpret_cast<const ElfW(Rel) *>(addr);
        rel_count_ = rel_size / sizeof(ElfW(Rel));
    }
    if (has_plt_rel && plt_rel_size_ > 0) {
        uintptr_t addr = 0;
        if ((plt_rel_type != DT_REL && plt_rel_type != DT_RELA) ||
            !VaddrToRuntime(plt_rel_vaddr, plt_rel_size_, PF_R, &addr)) {
            LOGE("linker: %s invalid DT_JMPREL/DT_PLTREL table", name_.c_str());
            *err = LoadError::kError;
            return false;
        }
        plt_rel_ = reinterpret_cast<const uint8_t *>(addr);
    }
    if (has_android_rel && android_rel_size_ > 0) {
        uintptr_t addr = 0;
        if (!VaddrToRuntime(android_rel_vaddr, android_rel_size_, PF_R, &addr)) {
            LOGE("linker: %s DT_ANDROID_REL[A] out of readable PT_LOAD", name_.c_str());
            *err = LoadError::kError;
            return false;
        }
        android_rel_ = reinterpret_cast<const uint8_t *>(addr);
    }
    if (has_relr && relr_size > 0) {
        uintptr_t addr = 0;
        if (relrent != sizeof(ElfW(Relr)) || !VaddrToRuntime(relr_vaddr, relr_size, PF_R, &addr)) {
            LOGE("linker: %s invalid DT_RELR table", name_.c_str());
            *err = LoadError::kError;
            return false;
        }
        relr_ = reinterpret_cast<const ElfW(Relr) *>(addr);
        relr_count_ = relr_size / sizeof(ElfW(Relr));
    }
    if (has_init_func) {
        ElfW(Addr) check_vaddr = init_func_vaddr;
#if defined(__arm__)
        check_vaddr &= ~static_cast<ElfW(Addr)>(1);
#endif
        uintptr_t checked = 0;
        if (!VaddrToRuntime(check_vaddr, 1, PF_X, &checked)) {
            LOGE("linker: %s DT_INIT out of executable PT_LOAD", name_.c_str());
            *err = LoadError::kError;
            return false;
        }
        init_func_ = reinterpret_cast<void (*)()>(load_bias_ + init_func_vaddr);
    }
    if (has_fini_func) {
        ElfW(Addr) check_vaddr = fini_func_vaddr;
#if defined(__arm__)
        check_vaddr &= ~static_cast<ElfW(Addr)>(1);
#endif
        uintptr_t checked = 0;
        if (!VaddrToRuntime(check_vaddr, 1, PF_X, &checked)) {
            LOGE("linker: %s DT_FINI out of executable PT_LOAD", name_.c_str());
            *err = LoadError::kError;
            return false;
        }
        fini_func_ = reinterpret_cast<void (*)()>(load_bias_ + fini_func_vaddr);
    }
    if (has_init_array && init_array_size > 0) {
        uintptr_t addr = 0;
        if (!VaddrToRuntime(init_array_vaddr, init_array_size, PF_R, &addr)) {
            LOGE("linker: %s DT_INIT_ARRAY out of readable PT_LOAD", name_.c_str());
            *err = LoadError::kError;
            return false;
        }
        init_array_ = reinterpret_cast<ElfW(Addr) *>(addr);
        init_array_count_ = init_array_size / sizeof(ElfW(Addr));
    }
    if (has_fini_array && fini_array_size > 0) {
        uintptr_t addr = 0;
        if (!VaddrToRuntime(fini_array_vaddr, fini_array_size, PF_R, &addr)) {
            LOGE("linker: %s DT_FINI_ARRAY out of readable PT_LOAD", name_.c_str());
            *err = LoadError::kError;
            return false;
        }
        fini_array_ = reinterpret_cast<ElfW(Addr) *>(addr);
        fini_array_count_ = fini_array_size / sizeof(ElfW(Addr));
    }

    plt_is_rela_ = (plt_rel_type == DT_RELA);

    // Validate hash tables and derive dynsym_count_.
    if (has_gnu_hash_tag) {
        uintptr_t gnu_hash_addr = 0;
        if (!VaddrToRuntime(gnu_hash_vaddr, 4 * sizeof(uint32_t), PF_R, &gnu_hash_addr)) {
            LOGE("linker: %s DT_GNU_HASH header out of readable PT_LOAD", name_.c_str());
            *err = LoadError::kError;
            return false;
        }
        auto *h = reinterpret_cast<const uint32_t *>(gnu_hash_addr);
        gnu_nbucket_ = h[0];
        gnu_symndx_ = h[1];
        gnu_maskwords_ = h[2];
        gnu_shift2_ = h[3];
        size_t bloom_bytes = 0;
        size_t bucket_bytes = 0;
        if (gnu_nbucket_ == 0 || gnu_maskwords_ == 0 || !std::has_single_bit(gnu_maskwords_) ||
            gnu_shift2_ >= 32 ||
            __builtin_mul_overflow(static_cast<size_t>(gnu_maskwords_), sizeof(ElfW(Addr)),
                                   &bloom_bytes) ||
            __builtin_mul_overflow(gnu_nbucket_, sizeof(uint32_t), &bucket_bytes)) {
            LOGE("linker: %s invalid DT_GNU_HASH parameters", name_.c_str());
            *err = LoadError::kError;
            return false;
        }
        uintptr_t bloom_addr = 0;
        uintptr_t bucket_addr = 0;
        uintptr_t chain_base_addr = 0;
        if (__builtin_add_overflow(gnu_hash_addr, 4 * sizeof(uint32_t), &bloom_addr) ||
            __builtin_add_overflow(bloom_addr, bloom_bytes, &bucket_addr) ||
            __builtin_add_overflow(bucket_addr, bucket_bytes, &chain_base_addr) ||
            !InLoadSegment(bloom_addr, bloom_bytes, PF_R) ||
            !InLoadSegment(bucket_addr, bucket_bytes, PF_R)) {
            LOGE("linker: %s DT_GNU_HASH tables out of readable PT_LOAD", name_.c_str());
            *err = LoadError::kError;
            return false;
        }
        size_t chain_avail_bytes = 0;
        bool chain_in_seg = false;
        for (size_t i = 0; i < phnum_; ++i) {
            const auto &ph = phdr_[i];
            if (ph.p_type != PT_LOAD || ph.p_memsz == 0 || (ph.p_flags & PF_R) == 0 ||
                ph.p_vaddr < min_vaddr_) {
                continue;
            }
            const uintptr_t seg_start = map_start_ + static_cast<uintptr_t>(ph.p_vaddr - min_vaddr_);
            const uintptr_t seg_end = seg_start + ph.p_memsz;
            if (chain_base_addr >= seg_start && chain_base_addr <= seg_end) {
                chain_avail_bytes = seg_end - chain_base_addr;
                chain_in_seg = true;
                break;
            }
        }
        if (!chain_in_seg) {
            LOGE("linker: %s DT_GNU_HASH chain out of readable PT_LOAD", name_.c_str());
            *err = LoadError::kError;
            return false;
        }
        gnu_bloom_ = reinterpret_cast<const ElfW(Addr) *>(bloom_addr);
        gnu_bucket_ = reinterpret_cast<const uint32_t *>(bucket_addr);
        const auto *chain_base = reinterpret_cast<const uint32_t *>(chain_base_addr);
        const size_t max_chains = chain_avail_bytes / sizeof(uint32_t);
        gnu_chain_base_ = chain_base;
        gnu_chain_count_ = max_chains;
        has_gnu_hash_ = true;

        uint32_t max_idx = 0;
        for (size_t i = 0; i < gnu_nbucket_; i++) {
            if (gnu_bucket_[i] > max_idx) max_idx = gnu_bucket_[i];
        }
        if (max_idx >= gnu_symndx_) {
            size_t chain_off = static_cast<size_t>(max_idx - gnu_symndx_);
            if (chain_off >= max_chains) {
                LOGE("linker: %s DT_GNU_HASH bucket out of range", name_.c_str());
                *err = LoadError::kError;
                return false;
            }
            while ((chain_base[chain_off] & 1) == 0) {
                chain_off++;
                if (chain_off >= max_chains) {
                    LOGE("linker: %s DT_GNU_HASH chain unterminated", name_.c_str());
                    *err = LoadError::kError;
                    return false;
                }
            }
            dynsym_count_ = static_cast<size_t>(gnu_symndx_) + chain_off + 1;
        } else {
            dynsym_count_ = gnu_symndx_;
        }
    }

    if (has_sysv_hash_tag) {
        uintptr_t sysv_hash_addr = 0;
        if (!VaddrToRuntime(sysv_hash_vaddr, 2 * sizeof(uint32_t), PF_R, &sysv_hash_addr)) {
            LOGE("linker: %s DT_HASH header out of readable PT_LOAD", name_.c_str());
            *err = LoadError::kError;
            return false;
        }
        auto *h = reinterpret_cast<const uint32_t *>(sysv_hash_addr);
        sysv_nbucket_ = h[0];
        sysv_nchain_ = h[1];
        size_t total_words = 0;
        size_t hash_bytes = 0;
        if (__builtin_add_overflow(sysv_nbucket_, sysv_nchain_, &total_words) ||
            __builtin_add_overflow(total_words, size_t{2}, &total_words) ||
            __builtin_mul_overflow(total_words, sizeof(uint32_t), &hash_bytes) ||
            !InLoadSegment(sysv_hash_addr, hash_bytes, PF_R)) {
            LOGE("linker: %s DT_HASH table out of readable PT_LOAD", name_.c_str());
            *err = LoadError::kError;
            return false;
        }
        sysv_bucket_ = h + 2;
        sysv_chain_ = sysv_bucket_ + sysv_nbucket_;
        if (dynsym_count_ == 0) {
            dynsym_count_ = sysv_nchain_;
        }
    }

    size_t symtab_bytes = 0;
    if (dynsym_count_ > 0 &&
        (__builtin_mul_overflow(dynsym_count_, sizeof(ElfW(Sym)), &symtab_bytes) ||
         !InLoadSegment(reinterpret_cast<uintptr_t>(symtab_), symtab_bytes, PF_R))) {
        LOGE("linker: %s symtab (%zu entries) out of readable PT_LOAD", name_.c_str(), dynsym_count_);
        *err = LoadError::kError;
        return false;
    }

    // Second pass for DT_NEEDED now that strtab_ is validated.
    for (size_t di = 0; di < dyn_count && dynamic_[di].d_tag != DT_NULL; ++di) {
        if (dynamic_[di].d_tag == DT_NEEDED) {
            const char *needed = StrtabString(dynamic_[di].d_un.d_val);
            if (needed == nullptr) {
                LOGE("linker: %s invalid DT_NEEDED string offset", name_.c_str());
                *err = LoadError::kError;
                return false;
            }
            needed_names_.emplace_back(needed);
        }
    }

    return true;
}

// --------------------------------------------------------------------------
// Symbol lookup within this image
// --------------------------------------------------------------------------

static uint32_t GnuHash(const char *name) {
    uint32_t h = 5381;
    for (const uint8_t *p = reinterpret_cast<const uint8_t *>(name); *p != 0; p++) {
        h += (h << 5) + *p;
    }
    return h;
}

static uint32_t SysvHash(const char *name) {
    uint32_t h = 0, g;
    for (const uint8_t *p = reinterpret_cast<const uint8_t *>(name); *p != 0; p++) {
        h = (h << 4) + *p;
        g = h & 0xf0000000;
        h ^= g;
        h ^= g >> 24;
    }
    return h;
}

// Find an exported, defined symbol by name. Returns the Sym or nullptr.
static const ElfW(Sym) *
    LookupInImage(const ElfW(Sym) * symtab, size_t dynsym_count, const char *strtab,
                  size_t strtab_limit, const char *name, bool has_gnu, const uint32_t *gnu_bucket,
                  const uint32_t *gnu_chain_base, size_t gnu_chain_count, size_t gnu_nbucket,
                  uint32_t gnu_symndx, uint32_t gnu_maskwords, uint32_t gnu_shift2,
                  const ElfW(Addr) *gnu_bloom, const uint32_t *sysv_bucket,
                  const uint32_t *sysv_chain, size_t sysv_nbucket, size_t sysv_nchain) {
    if (name == nullptr || dynsym_count == 0) return nullptr;
    auto matches_name = [&](const ElfW(Sym) *s) -> bool {
        if (s->st_name >= strtab_limit) return false;
        const char *cand = strtab + s->st_name;
        if (memchr(cand, '\0', strtab_limit - s->st_name) == nullptr) return false;
        return strcmp(cand, name) == 0;
    };

    if (has_gnu) {
        if (gnu_maskwords == 0 || gnu_nbucket == 0 || gnu_shift2 >= 32 ||
            gnu_chain_base == nullptr) {
            return nullptr;
        }
        uint32_t hash = GnuHash(name);
        constexpr uint32_t kBits = sizeof(ElfW(Addr)) * 8;
        ElfW(Addr) word = gnu_bloom[(hash / kBits) & (gnu_maskwords - 1)];
        ElfW(Addr) mask = (static_cast<ElfW(Addr)>(1) << (hash % kBits)) |
                          (static_cast<ElfW(Addr)>(1) << ((hash >> gnu_shift2) % kBits));
        if ((word & mask) != mask) return nullptr;

        uint32_t n = gnu_bucket[hash % gnu_nbucket];
        if (n < gnu_symndx) return nullptr;
        while (n < dynsym_count) {
            const size_t chain_idx = static_cast<size_t>(n - gnu_symndx);
            if (chain_idx >= gnu_chain_count) break;
            const uint32_t chain_val = gnu_chain_base[chain_idx];
            if ((chain_val | 1u) == (hash | 1u)) {
                const ElfW(Sym) *s = &symtab[n];
                if (s->st_shndx != SHN_UNDEF && ELF_ST_BIND(s->st_info) != STB_LOCAL &&
                    matches_name(s)) {
                    return s;
                }
            }
            if ((chain_val & 1u) != 0) break;
            ++n;
        }
        return nullptr;
    }

    if (sysv_bucket != nullptr && sysv_nbucket > 0 && sysv_nchain > 0) {
        uint32_t hash = SysvHash(name);
        size_t steps = 0;
        for (uint32_t n = sysv_bucket[hash % sysv_nbucket];
             n != 0 && n < sysv_nchain && n < dynsym_count && steps < sysv_nchain;
             n = sysv_chain[n], ++steps) {
            const ElfW(Sym) *s = &symtab[n];
            if (s->st_shndx != SHN_UNDEF && ELF_ST_BIND(s->st_info) != STB_LOCAL &&
                matches_name(s)) {
                return s;
            }
        }
    }
    return nullptr;
}

void *Image::Symbol(const char *name) const {
    const auto strtab_addr = reinterpret_cast<uintptr_t>(strtab_);
    size_t strtab_limit = strsz_;
    if (strtab_limit == 0 && phdr_ != nullptr) {
        for (size_t i = 0; i < phnum_; ++i) {
            const auto &ph = phdr_[i];
            if (ph.p_type != PT_LOAD || ph.p_memsz == 0 || (ph.p_flags & PF_R) == 0 ||
                ph.p_vaddr < min_vaddr_) {
                continue;
            }
            const uintptr_t seg_start = map_start_ + static_cast<uintptr_t>(ph.p_vaddr - min_vaddr_);
            const uintptr_t seg_end = seg_start + ph.p_memsz;
            if (strtab_addr >= seg_start && strtab_addr < seg_end) {
                strtab_limit = seg_end - strtab_addr;
                break;
            }
        }
    }
    const ElfW(Sym) *s = LookupInImage(
        symtab_, dynsym_count_, strtab_, strtab_limit, name, has_gnu_hash_, gnu_bucket_,
        gnu_chain_base_, gnu_chain_count_, gnu_nbucket_, gnu_symndx_, gnu_maskwords_, gnu_shift2_,
        gnu_bloom_, sysv_bucket_, sysv_chain_, sysv_nbucket_, sysv_nchain_);
    if (s == nullptr) return nullptr;
    ElfW(Addr) addr = load_bias_ + s->st_value;
    // Mirror dlsym: an exported ifunc resolves to the address its resolver picks.
    if (ELF_ST_TYPE(s->st_info) == STT_GNU_IFUNC) {
        ElfW(Addr) check_vaddr = s->st_value;
#if defined(__arm__)
        check_vaddr &= ~static_cast<ElfW(Addr)>(1);
#endif
        if (!VaddrToRuntime(check_vaddr, 1, PF_X, nullptr)) {
            LOGE("linker: %s IFUNC resolver for '%s' out of executable PT_LOAD", name_.c_str(),
                 name ? name : "");
            return nullptr;
        }
        addr = CallIfuncResolver(addr);
    }
    return reinterpret_cast<void *>(addr);
}

const char *Image::AddrToSym(const void *addr, void **out_saddr) const {
    auto a = reinterpret_cast<uintptr_t>(addr);
    if (a < map_start_ || a >= map_start_ + map_size_ || dynsym_count_ == 0) return nullptr;
    ElfW(Addr) target = a - load_bias_;  // back to a module vaddr
#if defined(__arm__)
    target &= ~static_cast<ElfW(Addr)>(1);
#endif

    const char *best_name = nullptr;
    ElfW(Addr) best_val = 0;
    ElfW(Addr) best_raw_val = 0;
    for (size_t i = 0; i < dynsym_count_; i++) {
        const ElfW(Sym) &s = symtab_[i];
        if (s.st_shndx == SHN_UNDEF || s.st_name == 0) continue;
        unsigned t = ELF_ST_TYPE(s.st_info);
        if (t != STT_FUNC && t != STT_OBJECT && t != STT_GNU_IFUNC) continue;
        ElfW(Addr) sym_val = s.st_value;
#if defined(__arm__)
        if (t == STT_FUNC || t == STT_GNU_IFUNC) sym_val &= ~static_cast<ElfW(Addr)>(1);
#endif
        if (sym_val > target) continue;                               // symbol starts after addr
        if (s.st_size != 0 && (target - sym_val) >= s.st_size) continue;  // past symbol end
        if (best_name != nullptr && sym_val < best_val) continue;     // farther back
        const char *sym_name = StrtabString(s.st_name);
        if (sym_name == nullptr) continue;
        best_val = sym_val;
        best_raw_val = s.st_value;
        best_name = sym_name;
    }
    if (best_name == nullptr) return nullptr;
    if (out_saddr != nullptr) *out_saddr = reinterpret_cast<void *>(load_bias_ + best_raw_val);
    return best_name;
}

// --------------------------------------------------------------------------
// Symbol resolution for relocations
// --------------------------------------------------------------------------

void *Image::ResolveSymbol(const char *name, bool *is_weak_undef) const {
    *is_weak_undef = false;

    // 1. Interpose table (dl_iterate_phdr, dladdr, dlsym, dlclose, ...).
    if (void *ov = InterposeLookup(name)) return ov;

    // 2. This image itself (Bsymbolic-style: a module's own static libc++ must
    //    bind to itself, not to a same-named symbol elsewhere).
    if (void *self = Symbol(name)) return self;

    // 3. DT_NEEDED libraries, in order, through the system linker.
    for (void *h : needed_handles_) {
        if (h == nullptr) continue;
        if (void *sym = dlsym(h, name)) return sym;
    }

    // 4. Global default scope.
    if (void *sym = dlsym(RTLD_DEFAULT, name)) return sym;

    *is_weak_undef = true;
    return nullptr;
}

// --------------------------------------------------------------------------
// Relocation
// --------------------------------------------------------------------------

bool Image::Relocate(LoadError *err) {
    // Resolve DT_NEEDED up front (eager); they are nearly always already
    // resident in Zygote, so RTLD_NOLOAD succeeds without touching solist.
    for (const auto &n : needed_names_) {
        void *h = dlopen(n.c_str(), RTLD_NOW | RTLD_NOLOAD);
        if (h == nullptr) h = dlopen(n.c_str(), RTLD_NOW);
        if (h == nullptr) {
            LOGW("linker: %s needs %s which is not loadable: %s", name_.c_str(), n.c_str(),
                 dlerror());
        }
        needed_handles_.push_back(h);
    }

    struct PendingIfunc {
        ElfW(Addr) *where;
        uintptr_t resolver;
        int64_t addend;
    };
    std::vector<PendingIfunc> pending_ifuncs;

    bool ok = true;

    auto queue_ifunc = [&](ElfW(Addr) *where, ElfW(Addr) resolver_vaddr, int64_t addend) {
        ElfW(Addr) check_vaddr = resolver_vaddr;
#if defined(__arm__)
        check_vaddr &= ~static_cast<ElfW(Addr)>(1);
#endif
        if (!VaddrToRuntime(check_vaddr, 1, PF_X, nullptr)) {
            LOGE("linker: %s IFUNC resolver vaddr 0x%llx not in executable PT_LOAD", name_.c_str(),
                 static_cast<unsigned long long>(resolver_vaddr));
            *err = LoadError::kError;
            ok = false;
            return;
        }
        pending_ifuncs.push_back(
            PendingIfunc{where, static_cast<uintptr_t>(load_bias_ + resolver_vaddr), addend});
    };

    auto apply = [&](ElfW(Addr) offset, uint64_t info, int64_t addend, bool has_explicit_addend) {
        uint32_t type = RELOC_R_TYPE(info);
        uint32_t sym = RELOC_R_SYM(info);

        if (type == 0) return;

        if (IsTlsReloc(type)) {
            LOGW("linker: %s uses TLS relocation (type %u), refusing", name_.c_str(), type);
            *err = LoadError::kUnsupported;
            ok = false;
            return;
        }

        uintptr_t where_addr = 0;
        if (!VaddrToRuntime(offset, sizeof(ElfW(Addr)), PF_W, &where_addr)) {
            LOGE("linker: %s relocation target offset 0x%llx not in writable PT_LOAD, type=%u",
                 name_.c_str(), static_cast<unsigned long long>(offset), type);
            *err = LoadError::kError;
            ok = false;
            return;
        }
        auto *where = reinterpret_cast<ElfW(Addr) *>(where_addr);

        // On REL targets (ARM32/i386), JUMP_SLOT and GLOB_DAT resolve to S only (no
        // implicit addend in *where), whereas ABS/RELATIVE/IRELATIVE carry an in-place
        // addend. RELA targets (ARM64/x86_64/RISC-V) always supply an explicit r_addend.
        if (!has_explicit_addend && type != RELOC_JUMP_SLOT && type != RELOC_GLOB_DAT) {
            addend = static_cast<int64_t>(static_cast<intptr_t>(*where));
        }

        if (type == RELOC_RELATIVE) {
            *where = load_bias_ + addend;
            return;
        }
        if (type == RELOC_IRELATIVE) {
            if (addend < 0) {
                LOGE("linker: %s negative IRELATIVE resolver addend %lld", name_.c_str(),
                     static_cast<long long>(addend));
                *err = LoadError::kError;
                ok = false;
                return;
            }
            queue_ifunc(where, static_cast<ElfW(Addr)>(addend), 0);
            return;
        }

        // Symbol-based relocation. Per ELF spec, symbol index 0 (STN_UNDEF) resolves to 0.
        ElfW(Addr) value = 0;
        ElfW(Addr) local_ifunc_vaddr = 0;
        bool is_local_ifunc = false;
        if (sym != 0) {
            if (sym >= dynsym_count_) {
                LOGE("linker: %s symbol index %u out of range (dynsym_count=%zu)", name_.c_str(),
                     sym, dynsym_count_);
                *err = LoadError::kError;
                ok = false;
                return;
            }
            const ElfW(Sym) *s = &symtab_[sym];

            if (s->st_shndx != SHN_UNDEF) {
                // Defined in this module (local or global): resolve module-first to
                // our own definition. For an ifunc, st_value is the resolver — defer
                // calling it until all non-IFUNC relocations complete.
                value = load_bias_ + s->st_value;
                if (ELF_ST_TYPE(s->st_info) == STT_GNU_IFUNC) {
                    is_local_ifunc = true;
                    local_ifunc_vaddr = s->st_value;
                }
            } else {
                // Undefined here: resolve externally. dlsym already runs an ifunc
                // resolver, so nothing extra to do for those.
                const char *sym_name = StrtabString(s->st_name);
                if (sym_name == nullptr) {
                    LOGE("linker: %s invalid symbol name offset %u", name_.c_str(), s->st_name);
                    *err = LoadError::kError;
                    ok = false;
                    return;
                }
                bool weak_undef = false;
                void *resolved = ResolveSymbol(sym_name, &weak_undef);
                if (resolved == nullptr) {
                    if (ELF_ST_BIND(s->st_info) == STB_WEAK) {
                        value = 0;  // Permitted: weak undefined resolves to 0.
                    } else {
                        LOGE("linker: %s cannot resolve symbol '%s'", name_.c_str(), sym_name);
                        *err = LoadError::kError;
                        ok = false;
                        return;
                    }
                } else {
                    value = reinterpret_cast<ElfW(Addr)>(resolved);
                }
            }
        }

        switch (type) {
            case RELOC_JUMP_SLOT:
                // S only: on REL targets the in-place value is a PLT stub, not
                // an addend; on RELA targets the addend is 0.
                if (is_local_ifunc) {
                    queue_ifunc(where, local_ifunc_vaddr, 0);
                } else {
                    *where = value;
                }
                break;
            case RELOC_GLOB_DAT:
                if (is_local_ifunc) {
                    queue_ifunc(where, local_ifunc_vaddr, addend);
                } else {
                    *where = value + addend;
                }
                break;
#if (RELOC_ABS) != (RELOC_GLOB_DAT)
            case RELOC_ABS:
                if (is_local_ifunc) {
                    queue_ifunc(where, local_ifunc_vaddr, addend);
                } else {
                    *where = value + addend;
                }
                break;
#endif
            default:
                LOGE("linker: %s unsupported relocation type %u", name_.c_str(), type);
                *err = LoadError::kUnsupported;
                ok = false;
                return;
        }
    };

    // RELR first (relative-only, cheapest).
    if (relr_ != nullptr && relr_count_ > 0) {
        if (!ForEachRelr(relr_, relr_count_, load_bias_, [&](ElfW(Addr) *w) {
                if (!ok) return;
                auto wa = reinterpret_cast<uintptr_t>(w);
                if (!InLoadSegment(wa, sizeof(ElfW(Addr)), PF_W)) {
                    LOGE("linker: %s RELR target %p not in writable PT_LOAD", name_.c_str(), w);
                    *err = LoadError::kError;
                    ok = false;
                    return;
                }
                *w += load_bias_;
            })) {
            LOGE("linker: %s malformed RELR table", name_.c_str());
            *err = LoadError::kError;
            return false;
        }
        if (!ok) return false;
    }

    // APS2 packed.
    if (android_rel_ != nullptr && android_rel_size_ > 0) {
        const bool is_rela = android_is_rela_;
        if (!ForEachPackedReloc(android_rel_, android_rel_size_,
                                [&](ElfW(Addr) off, uint64_t info, int64_t add) {
                                    if (ok) apply(off, info, add, is_rela);
                                })) {
            *err = LoadError::kError;
            return false;
        }
        if (!ok) return false;
    }

    // Plain RELA.
    for (size_t i = 0; i < rela_count_ && ok; i++) {
        apply(rela_[i].r_offset, rela_[i].r_info, rela_[i].r_addend, /*has_explicit_addend=*/true);
    }
    // Plain REL (implicit addend read from the slot after bounds validation).
    for (size_t i = 0; i < rel_count_ && ok; i++) {
        apply(rel_[i].r_offset, rel_[i].r_info, 0, /*has_explicit_addend=*/false);
    }

    // PLT relocations (JMPREL). With BIND_NOW these resolve eagerly; we always
    // resolve them eagerly regardless, since we do not install a lazy resolver.
    if (plt_rel_ != nullptr && plt_rel_size_ > 0 && ok) {
        if (plt_is_rela_) {
            auto *r = reinterpret_cast<const ElfW(Rela) *>(plt_rel_);
            size_t n = plt_rel_size_ / sizeof(ElfW(Rela));
            for (size_t i = 0; i < n && ok; i++) {
                apply(r[i].r_offset, r[i].r_info, r[i].r_addend, /*has_explicit_addend=*/true);
            }
        } else {
            auto *r = reinterpret_cast<const ElfW(Rel) *>(plt_rel_);
            size_t n = plt_rel_size_ / sizeof(ElfW(Rel));
            for (size_t i = 0; i < n && ok; i++) {
                apply(r[i].r_offset, r[i].r_info, 0, /*has_explicit_addend=*/false);
            }
        }
    }

    // Run deferred IRELATIVE and local STT_GNU_IFUNC resolvers only after all
    // non-IFUNC relocations (RELR -> APS2 -> RELA -> REL -> JMPREL) have
    // populated the image's GOT/data pointers.
    if (ok) {
        for (const auto &entry : pending_ifuncs) {
            if (!IsExecutableInImage(entry.resolver)) {
                LOGE("linker: %s IFUNC resolver %p not in executable PT_LOAD", name_.c_str(),
                     reinterpret_cast<void *>(entry.resolver));
                *err = LoadError::kError;
                return false;
            }
            *entry.where =
                CallIfuncResolver(entry.resolver) + static_cast<ElfW(Addr)>(entry.addend);
        }
    }

    return ok;
}

// --------------------------------------------------------------------------
// Protection + constructors
// --------------------------------------------------------------------------

bool Image::SetSegmentProtections() {
    const size_t pg = PageSize();
    if (map_size_ == 0 || (map_size_ % pg) != 0) return false;
    const size_t num_pages = map_size_ / pg;
    // Compute the union of segment permissions per page so 4 KiB-aligned ELFs
    // running on 16 KiB page kernels retain both execute and write permissions
    // on shared boundary pages instead of stripping PROT_EXEC.
    std::vector<int> page_prots(num_pages, -1);
#if defined(__aarch64__)
    const bool use_bti = wants_bti_ && ((GetAarch64Hwcap().hwcap2 & HWCAP2_BTI) != 0);
#endif

    for (size_t i = 0; i < phnum_; i++) {
        if (phdr_[i].p_type != PT_LOAD || phdr_[i].p_memsz == 0) continue;
        uintptr_t start = load_bias_ + PageStart(phdr_[i].p_vaddr, pg);
        uintptr_t end = load_bias_ + PageEnd(phdr_[i].p_vaddr + phdr_[i].p_memsz, pg);
        if (start < map_start_ || end > map_start_ + map_size_) return false;
        int prot = ToProt(phdr_[i].p_flags);
#if defined(__aarch64__)
        // Enforce BTI on executable segments only when both the CPU supports BTI
        // and the module advertised it (GNU_PROPERTY_AARCH64_FEATURE_1_BTI);
        // adding PROT_BTI to code without landing pads would fault indirect branches.
        if (use_bti && (prot & PROT_EXEC)) prot |= PROT_BTI;
#endif
        size_t first_pg = (start - map_start_) / pg;
        size_t last_pg = (end - map_start_) / pg;
        for (size_t p = first_pg; p < last_pg; p++) {
            page_prots[p] = (page_prots[p] < 0) ? prot : (page_prots[p] | prot);
        }
    }

    for (size_t p = 0; p < num_pages;) {
        if (page_prots[p] < 0) {
            p++;
            continue;
        }
        int prot = page_prots[p];
        size_t run_end = p + 1;
        while (run_end < num_pages && page_prots[run_end] == prot) run_end++;

        uintptr_t start = map_start_ + p * pg;
        size_t len = (run_end - p) * pg;
        if (mprotect(reinterpret_cast<void *>(start), len, prot) != 0) {
#if defined(__aarch64__)
            if (prot & PROT_BTI) {
                int fallback_prot = prot & ~PROT_BTI;
                if (mprotect(reinterpret_cast<void *>(start), len, fallback_prot) == 0) {
                    LOGW("linker: %s PROT_BTI rejected for segment at %p, continuing without it",
                         name_.c_str(), reinterpret_cast<void *>(start));
                    if (fallback_prot & PROT_EXEC) {
                        __builtin___clear_cache(reinterpret_cast<char *>(start),
                                                reinterpret_cast<char *>(start + len));
                    }
                    p = run_end;
                    continue;
                }
            }
#endif
            LOGE("linker: %s mprotect(%p, %zu, 0x%x) failed: %s", name_.c_str(),
                 reinterpret_cast<void *>(start), len, prot, strerror(errno));
            return false;
        }
        if (prot & PROT_EXEC) {
            __builtin___clear_cache(reinterpret_cast<char *>(start),
                                    reinterpret_cast<char *>(start + len));
        }
        p = run_end;
    }
    return true;
}

void Image::ApplyRelro() {
    const size_t pg = PageSize();
    for (size_t i = 0; i < phnum_; i++) {
        if (phdr_[i].p_type != PT_GNU_RELRO || phdr_[i].p_memsz == 0) continue;
        const uintptr_t relro_vstart = phdr_[i].p_vaddr;
        const uintptr_t relro_vend = phdr_[i].p_vaddr + phdr_[i].p_memsz;
        const uintptr_t first_page_v = PageStart(relro_vstart, pg);
        const uintptr_t last_page_v = PageEnd(relro_vend, pg);

        // Seal only pages that do not share space with an executable segment or
        // with non-RELRO writable bytes (.data/.bss on 4 KiB-aligned ELFs under
        // 16 KiB kernels).
        uintptr_t run_start = 0;
        uintptr_t run_end = 0;
        auto flush_run = [&]() {
            if (run_end > run_start) {
                mprotect(reinterpret_cast<void *>(load_bias_ + run_start), run_end - run_start,
                         PROT_READ);
            }
            run_start = run_end = 0;
        };

        for (uintptr_t pv = first_page_v; pv < last_page_v; pv += pg) {
            const uintptr_t pe = pv + pg;
            bool safe_to_seal = true;
            for (size_t j = 0; j < phnum_; j++) {
                if (phdr_[j].p_type != PT_LOAD || phdr_[j].p_memsz == 0) continue;
                const uintptr_t sv = phdr_[j].p_vaddr;
                const uintptr_t se = sv + phdr_[j].p_memsz;
                if (se <= pv || sv >= pe) continue;  // no overlap with this page

                if (phdr_[j].p_flags & PF_X) {
                    safe_to_seal = false;
                    break;
                }
                if (phdr_[j].p_flags & PF_W) {
                    const uintptr_t ov_start = std::max(sv, pv);
                    const uintptr_t ov_end = std::min(se, pe);
                    if (ov_start < relro_vstart || ov_end > relro_vend) {
                        safe_to_seal = false;
                        break;
                    }
                }
            }
            if (safe_to_seal) {
                if (run_end == pv && run_end != 0) {
                    run_end = pe;
                } else {
                    flush_run();
                    run_start = pv;
                    run_end = pe;
                }
            } else {
                flush_run();
            }
        }
        flush_run();
    }
}

void Image::CallConstructors() {
    if (constructors_called_) return;
    constructors_called_ = true;
    if (init_func_ != nullptr) init_func_();
    for (size_t i = 0; i < init_array_count_; i++) {
        auto fn = reinterpret_cast<void (*)()>(init_array_[i]);
        if (fn != nullptr && fn != reinterpret_cast<void (*)()>(-1)) fn();
    }
}

void Image::RegisterAtExit(void (*fn)(void *), void *arg, void *dso) {
    if (fn == nullptr) return;
    std::lock_guard<std::mutex> lk(atexit_lock_);
    atexit_entries_.push_back(AtExitEntry{fn, arg, dso});
}

void Image::RunAtExitHandlers(void *dso) {
    for (;;) {
        AtExitEntry entry{nullptr, nullptr, nullptr};
        {
            std::lock_guard<std::mutex> lk(atexit_lock_);
            auto it = atexit_entries_.end();
            while (it != atexit_entries_.begin()) {
                --it;
                if (dso == nullptr || it->dso == dso) {
                    entry = *it;
                    atexit_entries_.erase(it);
                    break;
                }
            }
        }
        if (entry.fn == nullptr) break;
        entry.fn(entry.arg);
    }
}

void Image::CallDestructors() {
    if (!constructors_called_) return;
    // Run per-image __cxa_atexit handlers in LIFO order (unlocked) before
    // .fini_array and .fini, matching Bionic's dlclose() teardown order.
    RunAtExitHandlers(nullptr);
    for (size_t i = fini_array_count_; i > 0; i--) {
        auto fn = reinterpret_cast<void (*)()>(fini_array_[i - 1]);
        if (fn != nullptr && fn != reinterpret_cast<void (*)()>(-1)) fn();
    }
    if (fini_func_ != nullptr) fini_func_();
}

// --------------------------------------------------------------------------
// Load / destroy
// --------------------------------------------------------------------------

Image *Image::Load(int fd, const char *name, bool anonymous, LoadError *err) {
    *err = LoadError::kNone;
    if (fd < 0) {
        *err = LoadError::kError;
        return nullptr;
    }

    ElfW(Ehdr) ehdr;
    if (!PreadFull(fd, &ehdr, sizeof(ehdr), 0)) {
        LOGE("linker: cannot read ELF header of %s", name);
        *err = LoadError::kError;
        return nullptr;
    }
    if (memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 ||
        ehdr.e_ident[EI_CLASS] != ELFCLASS_NATIVE ||
        ehdr.e_ident[EI_DATA] != ELFDATA2LSB ||
        ehdr.e_type != ET_DYN ||
        ehdr.e_machine != ELFMACHINE_NATIVE ||
        ehdr.e_phnum == 0 || ehdr.e_phentsize != sizeof(ElfW(Phdr))) {
        LOGE("linker: %s is not a compatible native ET_DYN shared object", name);
        *err = LoadError::kError;
        return nullptr;
    }

    std::vector<ElfW(Phdr)> phdrs(ehdr.e_phnum);
    if (!PreadFull(fd, phdrs.data(), ehdr.e_phnum * sizeof(ElfW(Phdr)),
                   static_cast<off_t>(ehdr.e_phoff))) {
        LOGE("linker: cannot read program headers of %s", name);
        *err = LoadError::kError;
        return nullptr;
    }

    // Refuse TLS up front, before committing any mapping.
    for (const auto &ph : phdrs) {
        if (ph.p_type == PT_TLS && ph.p_memsz > 0) {
            LOGW("linker: %s has PT_TLS, refusing (needs system linker)", name);
            *err = LoadError::kUnsupported;
            return nullptr;
        }
    }

    Image *raw_img = new (std::nothrow) Image();
    if (raw_img == nullptr) {
        *err = LoadError::kError;
        return nullptr;
    }
    std::shared_ptr<Image> img(raw_img);
    img->name_ = name ? name : "(anonymous)";

    if (!img->MapSegments(fd, ehdr, phdrs, anonymous, err) || !img->ParseDynamic(err)) {
        return nullptr;  // ~Image unmaps whatever was mapped.
    }

    // Final protections (text R-X + I-cache flush) BEFORE relocation, so ifunc
    // resolvers the relocation pass may call are executable and coherent.
    if (!img->SetSegmentProtections()) {
        *err = LoadError::kError;
        return nullptr;
    }

    // Register in the CFI shadow before Relocate() so any cross-DSO CFI
    // indirect call back into this image (from IFUNC resolvers or .init_array)
    // succeeds, and strictly pair with unregister_cfi_unchecked() in ~Image()
    // via cfi_registered_.
    register_cfi_unchecked(img->map_start_, img->map_size_);
    img->cfi_registered_ = true;

    if (!img->Relocate(err)) {
        return nullptr;
    }
    img->ApplyRelro();

    // Register before running constructors so dladdr / dl_iterate_phdr (e.g.
    // C++ exception unwinding) inside .init_array can already see this image.
    Image *raw_handle = img.get();
    {
        auto &reg = Registry();
        std::lock_guard<std::mutex> lk(reg.lock);
        reg.images.push_back(img);
    }
    img->CallConstructors();
    return raw_handle;
}

Image::~Image() {
    CallDestructors();
    for (void *h : needed_handles_) {
        if (h != nullptr) dlclose(h);
    }
    if (map_start_ != 0 && map_size_ != 0) {
        if (cfi_registered_) {
            unregister_cfi_unchecked(map_start_, map_size_);
        }
        munmap(reinterpret_cast<void *>(map_start_), map_size_);
    }
}

// --------------------------------------------------------------------------
// Public C-ish API + interpose support
// --------------------------------------------------------------------------

void *Dlopen(int fd, const char *name, bool anonymous, LoadError *err) {
    LoadError local = LoadError::kNone;
    Image *img = Image::Load(fd, name, anonymous, err ? err : &local);
    return img;
}

void *TryDlsym(void *handle, const char *name, bool *found) {
    if (found != nullptr) *found = false;
    if (handle == nullptr) return nullptr;
    std::shared_ptr<Image> pinned;
    {
        auto &reg = Registry();
        std::lock_guard<std::mutex> lk(reg.lock);
        for (const auto &i : reg.images) {
            if (i.get() == handle) {
                pinned = i;
                break;
            }
        }
    }
    if (!pinned) return nullptr;
    if (found != nullptr) *found = true;
    if (name == nullptr) return nullptr;
    return pinned->Symbol(name);
}

bool TryDlclose(void *handle, bool *found) {
    if (found != nullptr) *found = false;
    if (handle == nullptr) return false;
    std::shared_ptr<Image> dying;
    {
        auto &reg = Registry();
        std::lock_guard<std::mutex> lk(reg.lock);
        for (auto it = reg.images.begin(); it != reg.images.end(); ++it) {
            if (it->get() == handle) {
                if (found != nullptr) *found = true;
                const size_t pending_tls = (*it)->ActiveTlsDtors();
                if (pending_tls > 0) {
                    LOGW("linker: refusing dlclose(%s) with %zu active thread-local dtors",
                         (*it)->name().c_str(), pending_tls);
                    return false;
                }
                dying = std::move(*it);
                reg.images.erase(it);
                break;
            }
        }
    }
    return dying != nullptr;
}

void *Dlsym(void *handle, const char *name) {
    bool found = false;
    return TryDlsym(handle, name, &found);
}

bool Dlclose(void *handle) {
    bool found = false;
    return TryDlclose(handle, &found);
}

bool IsOurHandle(void *handle) {
    if (handle == nullptr) return false;
    auto &reg = Registry();
    std::lock_guard<std::mutex> lk(reg.lock);
    for (const auto &i : reg.images) {
        if (i.get() == handle) return true;
    }
    return false;
}

bool HasLoadedImages() {
    auto &reg = Registry();
    std::lock_guard<std::mutex> lk(reg.lock);
    return !reg.images.empty();
}

void WithImagesLocked(void (*fn)(void *), void *arg) {
    auto &reg = Registry();
    std::lock_guard<std::mutex> lk(reg.lock);
    fn(arg);
}

// Used by interpose.cpp's dladdr override.
std::shared_ptr<Image> FindImageByAddress(const void *addr) {
    auto &reg = Registry();
    std::lock_guard<std::mutex> lk(reg.lock);
    for (const auto &i : reg.images) {
        if (i->Contains(addr)) return i;
    }
    return nullptr;
}

void ForEachImage(void (*fn)(Image *, void *), void *arg) {
    std::vector<std::shared_ptr<Image>> snapshot;
    {
        auto &reg = Registry();
        std::lock_guard<std::mutex> lk(reg.lock);
        snapshot = reg.images;
    }
    for (const auto &i : snapshot) {
        fn(i.get(), arg);
    }
}

bool GnuPropertyNoteHasBti(const uint8_t *note, size_t size) {
    if (note == nullptr) return false;
    auto align_up_rem = [](size_t val, size_t align, size_t rem, size_t *out) -> bool {
        if (val > rem) return false;
        const size_t mask = align - 1;
        if (val > SIZE_MAX - mask) return false;
        const size_t aligned = (val + mask) & ~mask;
        if (aligned > rem) return false;
        *out = aligned;
        return true;
    };

    const uint8_t *p = note;
    size_t rem = size;
    while (rem >= 12) {
        const uint32_t namesz = ReadU32(p);
        const uint32_t descsz = ReadU32(p + 4);
        const uint32_t ntype = ReadU32(p + 8);
        p += 12;
        rem -= 12;

        size_t name_step = 0;
        if (!align_up_rem(namesz, 4, rem, &name_step)) break;
        const uint8_t *name = p;
        p += name_step;
        rem -= name_step;

        if (descsz > rem) break;
        const uint8_t *desc = p;

        if (ntype == NT_GNU_PROPERTY_TYPE_0 && namesz == 4 && memcmp(name, "GNU", 4) == 0) {
            const uint8_t *pp = desc;
            size_t prem = descsz;
            // Each property: pr_type (u32), pr_datasz (u32), data, padded to a
            // pointer-size boundary (8 on LP64, 4 on ILP32).
            while (prem >= 8) {
                const uint32_t pr_type = ReadU32(pp);
                const uint32_t pr_datasz = ReadU32(pp + 4);
                pp += 8;
                prem -= 8;
                if (pr_datasz > prem) break;
                if (pr_type == GNU_PROPERTY_AARCH64_FEATURE_1_AND && pr_datasz >= 4) {
                    if (ReadU32(pp) & GNU_PROPERTY_AARCH64_FEATURE_1_BTI) return true;
                }
                size_t pr_step = 0;
                if (!align_up_rem(pr_datasz, sizeof(ElfW(Addr)), prem, &pr_step)) break;
                pp += pr_step;
                prem -= pr_step;
            }
        }

        size_t desc_step = 0;
        if (!align_up_rem(descsz, 4, rem, &desc_step)) break;
        p += desc_step;
        rem -= desc_step;
    }
    return false;
}

}  // namespace linker
