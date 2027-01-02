#include "plt_hook.hpp"

#include <elf.h>
#include <fcntl.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>
#include <climits>
#include <cstdint>
#include <cstring>

#if defined(__LP64__)
#define SB_ELFW(type) Elf64_##type
#else
#define SB_ELFW(type) Elf32_##type
#endif

#ifndef DT_ANDROID_REL
#define DT_ANDROID_REL 0x6000000f
#endif
#ifndef DT_ANDROID_RELSZ
#define DT_ANDROID_RELSZ 0x60000010
#endif
#ifndef DT_ANDROID_RELA
#define DT_ANDROID_RELA 0x60000011
#endif
#ifndef DT_ANDROID_RELASZ
#define DT_ANDROID_RELASZ 0x60000012
#endif

#if defined(__aarch64__)
#ifndef R_AARCH64_ABS64
#define R_AARCH64_ABS64 257
#endif
#ifndef R_AARCH64_GLOB_DAT
#define R_AARCH64_GLOB_DAT 1025
#endif
#ifndef R_AARCH64_JUMP_SLOT
#define R_AARCH64_JUMP_SLOT 1026
#endif
#elif defined(__arm__)
#ifndef R_ARM_ABS32
#define R_ARM_ABS32 2
#endif
#ifndef R_ARM_GLOB_DAT
#define R_ARM_GLOB_DAT 21
#endif
#ifndef R_ARM_JUMP_SLOT
#define R_ARM_JUMP_SLOT 22
#endif
#elif defined(__x86_64__)
#ifndef R_X86_64_64
#define R_X86_64_64 1
#endif
#ifndef R_X86_64_GLOB_DAT
#define R_X86_64_GLOB_DAT 6
#endif
#ifndef R_X86_64_JUMP_SLOT
#define R_X86_64_JUMP_SLOT 7
#endif
#elif defined(__i386__)
#ifndef R_386_32
#define R_386_32 1
#endif
#ifndef R_386_GLOB_DAT
#define R_386_GLOB_DAT 6
#endif
#ifndef R_386_JMP_SLOT
#define R_386_JMP_SLOT 7
#endif
#elif defined(__riscv)
#ifndef R_RISCV_64
#define R_RISCV_64 2
#endif
#ifndef R_RISCV_JUMP_SLOT
#define R_RISCV_JUMP_SLOT 5
#endif
#endif

namespace init_bridge {
namespace {

constexpr size_t kMaxPatchedSlots = 1024;
constexpr size_t kMaxVmas = 2048;
constexpr size_t kMaxMappedElfs = 256;
constexpr size_t kMaxPathLen = 192;
constexpr size_t kMaxPhnum = 128;
constexpr size_t kMaxSymbolNameLen = 256;

constexpr uint64_t kRelocGroupedByInfo = 1ULL << 0;
constexpr uint64_t kRelocGroupedByOffsetDelta = 1ULL << 1;
constexpr uint64_t kRelocGroupedByAddend = 1ULL << 2;
constexpr uint64_t kRelocGroupHasAddend = 1ULL << 3;

struct PatchedSlot {
    uintptr_t *slot;
    uintptr_t old_val;
    uintptr_t page;
    int orig_prot;
};

struct VmaEntry {
    uintptr_t start;
    uintptr_t end;
    int prot;
};

struct RawElfCandidate {
    uintptr_t start;
    uintptr_t end;
    char path[kMaxPathLen];
};

struct MappedElf {
    uintptr_t bias;
    const SB_ELFW(Phdr) *phdr;
    SB_ELFW(Half) phnum;
    bool is_main_exe;
    char path[kMaxPathLen];
};

struct MapsSnapshot {
    VmaEntry vmas[kMaxVmas];
    size_t vma_count;
    bool vmas_overflowed;
    uintptr_t last_vma_end;

    MappedElf elfs[kMaxMappedElfs];
    size_t elf_count;
};

PatchedSlot g_patched[kMaxPatchedSlots] = {};
size_t g_patched_count = 0;

struct ExecFileKey {
    uintptr_t dev_major;
    uintptr_t dev_minor;
    uint64_t inode;
};

constexpr size_t kMaxExecFileKeys = 512;

MapsSnapshot g_snapshot = {};
RawElfCandidate g_candidates[kMaxMappedElfs] = {};
ExecFileKey g_exec_keys[kMaxExecFileKeys] = {};

size_t get_page_size() {
    static size_t pg = 0;
    if (!pg) {
        unsigned long val = getauxval(AT_PAGESZ);
        pg = val > 0 ? static_cast<size_t>(val) : 4096U;
    }
    return pg;
}

const char *path_basename(const char *path) {
    if (!path) return "";
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

bool is_libc_name(const char *path) {
    const char *base = path_basename(path);
    return strcmp(base, "libc.so") == 0 || strncmp(base, "libc.so.", 8) == 0;
}

int parse_hex_uintptr(const char *s, const char **end_out, uintptr_t &out) {
    uintptr_t v = 0;
    size_t digits = 0;
    while (*s) {
        char c = *s;
        unsigned d = 0;
        if (c >= '0' && c <= '9') {
            d = static_cast<unsigned>(c - '0');
        } else if (c >= 'a' && c <= 'f') {
            d = static_cast<unsigned>(c - 'a' + 10);
        } else if (c >= 'A' && c <= 'F') {
            d = static_cast<unsigned>(c - 'A' + 10);
        } else {
            break;
        }
        v = (v << 4) | d;
        ++digits;
        ++s;
    }
    if (digits == 0) return -1;
    *end_out = s;
    out = v;
    return 0;
}

bool add_overflow(uintptr_t base, size_t len, uintptr_t &end_out) {
    if (len > UINTPTR_MAX - base) return true;
    end_out = base + len;
    return false;
}

bool mul_overflow(size_t a, size_t b, size_t &out) {
    if (a != 0 && b > SIZE_MAX / a) return true;
    out = a * b;
    return false;
}

void insert_vma_sorted(MapsSnapshot &snap, uintptr_t start, uintptr_t end, int prot) {
    if (end <= start) return;
    if (snap.vma_count >= kMaxVmas) {
        snap.vmas_overflowed = true;
        return;
    }
    size_t idx = snap.vma_count;
    while (idx > 0 && snap.vmas[idx - 1].start > start) {
        snap.vmas[idx] = snap.vmas[idx - 1];
        --idx;
    }
    snap.vmas[idx] = VmaEntry{start, end, prot};
    ++snap.vma_count;
    if (snap.vmas[snap.vma_count - 1].end > snap.last_vma_end) {
        snap.last_vma_end = snap.vmas[snap.vma_count - 1].end;
    }
}

const VmaEntry *find_vma(const MapsSnapshot &snap, uintptr_t addr) {
    size_t lo = 0;
    size_t hi = snap.vma_count;
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2;
        const auto &v = snap.vmas[mid];
        if (addr < v.start) {
            hi = mid;
        } else if (addr >= v.end) {
            lo = mid + 1;
        } else {
            return &v;
        }
    }
    return nullptr;
}

// Fallback single-address query used only if `/proc/self/maps` exceeded `kMaxVmas` entries.
bool query_vma_overflow_fallback(uintptr_t addr, VmaEntry &out) {
    const int fd =
        static_cast<int>(syscall(SYS_openat, AT_FDCWD, "/proc/self/maps", O_RDONLY | O_CLOEXEC, 0));
    if (fd < 0) return false;

    char buf[4224] = {};
    size_t len = 0;
    bool skip_rest_of_line = false;
    for (;;) {
        const long n = syscall(SYS_read, fd, buf + len, sizeof(buf) - 1 - len);
        if (n < 0 && errno == EINTR) continue;
        if (n > 0) len += static_cast<size_t>(n);
        buf[len] = '\0';

        char *cur = buf;
        char *nl = nullptr;
        while ((nl = static_cast<char *>(memchr(cur, '\n', static_cast<size_t>(buf + len - cur)))) !=
               nullptr) {
            *nl = '\0';
            if (!skip_rest_of_line) {
                uintptr_t start = 0;
                uintptr_t end = 0;
                const char *p = nullptr;
                if (parse_hex_uintptr(cur, &p, start) == 0 && *p == '-' &&
                    parse_hex_uintptr(p + 1, &p, end) == 0 && *p == ' ' && addr >= start &&
                    addr < end && p[1] && p[2] && p[3] && p[4] == ' ') {
                    int prot = 0;
                    if (p[1] == 'r') prot |= PROT_READ;
                    if (p[2] == 'w') prot |= PROT_WRITE;
                    if (p[3] == 'x') prot |= PROT_EXEC;
                    out = VmaEntry{start, end, prot};
                    syscall(SYS_close, fd);
                    return true;
                }
            }
            skip_rest_of_line = false;
            cur = nl + 1;
        }
        const size_t rem = static_cast<size_t>(buf + len - cur);
        if (rem >= sizeof(buf) - 1) {
            skip_rest_of_line = true;
            len = 0;
        } else if (rem > 0) {
            memmove(buf, cur, rem);
            len = rem;
        } else {
            len = 0;
        }
        if (n <= 0) break;
    }
    syscall(SYS_close, fd);
    return false;
}

bool lookup_vma(const MapsSnapshot &snap, uintptr_t addr, VmaEntry &out) {
    if (const VmaEntry *v = find_vma(snap, addr)) {
        out = *v;
        return true;
    }
    if (snap.vmas_overflowed && addr >= snap.last_vma_end) {
        return query_vma_overflow_fallback(addr, out);
    }
    return false;
}

bool is_range_readable(const MapsSnapshot &snap, uintptr_t addr, size_t len) {
    if (addr == 0 || len == 0) return false;
    uintptr_t target_end = 0;
    if (add_overflow(addr, len, target_end)) return false;

    uintptr_t cur = addr;
    while (cur < target_end) {
        VmaEntry vma{};
        if (!lookup_vma(snap, cur, vma) || (vma.prot & PROT_READ) == 0 || vma.end <= cur) {
            return false;
        }
        cur = vma.end;
    }
    return true;
}

bool is_cstring_readable(const MapsSnapshot &snap, const char *str, size_t max_len) {
    if (!str || max_len == 0) return false;
    uintptr_t cur = reinterpret_cast<uintptr_t>(str);
    size_t remaining = max_len;
    while (remaining > 0) {
        VmaEntry vma{};
        if (!lookup_vma(snap, cur, vma) || (vma.prot & PROT_READ) == 0 || vma.end <= cur) {
            return false;
        }
        const size_t avail = static_cast<size_t>(vma.end - cur);
        const size_t chunk = avail < remaining ? avail : remaining;
        if (memchr(reinterpret_cast<const void *>(cur), '\0', chunk) != nullptr) {
            return true;
        }
        cur += chunk;
        remaining -= chunk;
    }
    return false;
}

void copy_truncated(char (&dst)[kMaxPathLen], const char *src) {
    if (!src) {
        dst[0] = '\0';
        return;
    }
    const size_t len = strnlen(src, kMaxPathLen - 1);
    memcpy(dst, src, len);
    dst[len] = '\0';
}

bool validate_loaded_elf(const MapsSnapshot &snap, uintptr_t bias, const SB_ELFW(Phdr) *phdr,
                         SB_ELFW(Half) phnum) {
    if (!phdr || phnum == 0 || phnum > kMaxPhnum) return false;
    size_t phdr_bytes = 0;
    if (mul_overflow(static_cast<size_t>(phnum), sizeof(SB_ELFW(Phdr)), phdr_bytes)) return false;
    if (!is_range_readable(snap, reinterpret_cast<uintptr_t>(phdr), phdr_bytes)) return false;

    const SB_ELFW(Phdr) *dyn_phdr = nullptr;
    bool has_exec_load = false;
    bool all_loads_mapped = true;
    for (SB_ELFW(Half) i = 0; i < phnum; ++i) {
        const auto &ph = phdr[i];
        if (ph.p_type == PT_DYNAMIC && ph.p_memsz >= sizeof(SB_ELFW(Dyn))) {
            dyn_phdr = &ph;
        } else if (ph.p_type == PT_LOAD && ph.p_memsz > 0) {
            uintptr_t seg_start = 0;
            if (add_overflow(bias, static_cast<uintptr_t>(ph.p_vaddr), seg_start)) {
                all_loads_mapped = false;
                break;
            }
            VmaEntry vma{};
            if (!lookup_vma(snap, seg_start, vma)) {
                all_loads_mapped = false;
                break;
            }
            if ((ph.p_flags & PF_X) && (vma.prot & PROT_EXEC)) {
                has_exec_load = true;
            }
        }
    }
    if (!all_loads_mapped || !has_exec_load || !dyn_phdr) return false;

    uintptr_t dyn_addr = 0;
    if (add_overflow(bias, static_cast<uintptr_t>(dyn_phdr->p_vaddr), dyn_addr)) return false;
    if ((dyn_addr % alignof(SB_ELFW(Dyn))) != 0) return false;
    return is_range_readable(snap, dyn_addr, static_cast<size_t>(dyn_phdr->p_memsz));
}

MappedElf *find_elf_by_bias(MapsSnapshot &snap, uintptr_t bias) {
    for (size_t i = 0; i < snap.elf_count; ++i) {
        if (snap.elfs[i].bias == bias) return &snap.elfs[i];
    }
    return nullptr;
}

void try_add_elf_from_header(MapsSnapshot &snap, uintptr_t start, uintptr_t end, const char *path) {
    // Reserve the final slot for identify_main_executable() so non-main mappings cannot crowd it out.
    if (snap.elf_count >= kMaxMappedElfs - 1) return;
    if (end <= start || (end - start) < sizeof(SB_ELFW(Ehdr))) return;
    const size_t map_size = static_cast<size_t>(end - start);
    if (!is_range_readable(snap, start, sizeof(SB_ELFW(Ehdr)))) return;

    const auto *ehdr = reinterpret_cast<const SB_ELFW(Ehdr) *>(start);
    constexpr unsigned char kExpectedClass = (sizeof(void *) == 8) ? ELFCLASS64 : ELFCLASS32;
    if (ehdr->e_ident[EI_MAG0] != ELFMAG0 || ehdr->e_ident[EI_MAG1] != ELFMAG1 ||
        ehdr->e_ident[EI_MAG2] != ELFMAG2 || ehdr->e_ident[EI_MAG3] != ELFMAG3 ||
        ehdr->e_ident[EI_CLASS] != kExpectedClass || ehdr->e_ident[EI_DATA] != ELFDATA2LSB ||
        (ehdr->e_type != ET_DYN && ehdr->e_type != ET_EXEC) ||
        ehdr->e_phentsize != sizeof(SB_ELFW(Phdr)) || ehdr->e_phnum == 0 ||
        ehdr->e_phnum > kMaxPhnum || ehdr->e_phoff >= map_size ||
        (ehdr->e_phoff % alignof(SB_ELFW(Phdr))) != 0 ||
        static_cast<size_t>(ehdr->e_phnum) * sizeof(SB_ELFW(Phdr)) > map_size - ehdr->e_phoff) {
        return;
    }

    const auto *phdr = reinterpret_cast<const SB_ELFW(Phdr) *>(start + ehdr->e_phoff);
    bool have_bias = false;
    uintptr_t bias = 0;
    for (SB_ELFW(Half) i = 0; i < ehdr->e_phnum; ++i) {
        if (phdr[i].p_type == PT_PHDR) {
            bias = reinterpret_cast<uintptr_t>(phdr) - static_cast<uintptr_t>(phdr[i].p_vaddr);
            have_bias = true;
            break;
        }
    }
    if (!have_bias) {
        for (SB_ELFW(Half) i = 0; i < ehdr->e_phnum; ++i) {
            if (phdr[i].p_type == PT_LOAD && phdr[i].p_offset == 0) {
                bias = start - static_cast<uintptr_t>(phdr[i].p_vaddr);
                have_bias = true;
                break;
            }
        }
    }
    if (!have_bias || find_elf_by_bias(snap, bias) != nullptr) return;
    if (!validate_loaded_elf(snap, bias, phdr, ehdr->e_phnum)) return;

    auto &dst = snap.elfs[snap.elf_count++];
    dst.bias = bias;
    dst.phdr = phdr;
    dst.phnum = ehdr->e_phnum;
    dst.is_main_exe = false;
    copy_truncated(dst.path, path);
}

void identify_main_executable(MapsSnapshot &snap) {
    const unsigned long raw_phdr = getauxval(AT_PHDR);
    const unsigned long raw_phent = getauxval(AT_PHENT);
    const unsigned long raw_phnum = getauxval(AT_PHNUM);
    if (raw_phdr == 0 || raw_phent != sizeof(SB_ELFW(Phdr)) || raw_phnum == 0 ||
        raw_phnum > kMaxPhnum) {
        return;
    }

    const uintptr_t phdr_addr = static_cast<uintptr_t>(raw_phdr);
    const auto phnum = static_cast<SB_ELFW(Half)>(raw_phnum);
    if ((phdr_addr % alignof(SB_ELFW(Phdr))) != 0) return;

    size_t phdr_bytes = 0;
    if (mul_overflow(static_cast<size_t>(phnum), sizeof(SB_ELFW(Phdr)), phdr_bytes)) return;
    if (!is_range_readable(snap, phdr_addr, phdr_bytes)) return;

    const auto *phdr = reinterpret_cast<const SB_ELFW(Phdr) *>(phdr_addr);
    bool have_bias = false;
    uintptr_t bias = 0;
    for (SB_ELFW(Half) i = 0; i < phnum; ++i) {
        if (phdr[i].p_type == PT_PHDR) {
            bias = phdr_addr - static_cast<uintptr_t>(phdr[i].p_vaddr);
            have_bias = true;
            break;
        }
    }
    if (!have_bias) {
        VmaEntry vma{};
        if (lookup_vma(snap, phdr_addr, vma)) {
            for (SB_ELFW(Half) i = 0; i < phnum; ++i) {
                if (phdr[i].p_type == PT_LOAD && phdr[i].p_offset == 0) {
                    bias = vma.start - static_cast<uintptr_t>(phdr[i].p_vaddr);
                    have_bias = true;
                    break;
                }
            }
        }
    }
    if (!have_bias) return;

    if (MappedElf *existing = find_elf_by_bias(snap, bias)) {
        existing->is_main_exe = true;
        return;
    }

    if (snap.elf_count >= kMaxMappedElfs) return;
    if (!validate_loaded_elf(snap, bias, phdr, phnum)) return;

    auto &dst = snap.elfs[snap.elf_count++];
    dst.bias = bias;
    dst.phdr = phdr;
    dst.phnum = phnum;
    dst.is_main_exe = true;
    dst.path[0] = '\0';
}

int parse_dec_u64(const char *s, const char **end_out, uint64_t &out) {
    uint64_t v = 0;
    size_t digits = 0;
    while (*s >= '0' && *s <= '9') {
        const uint64_t d = static_cast<uint64_t>(*s - '0');
        if (v > (UINT64_MAX - d) / 10) return -1;
        v = v * 10 + d;
        ++digits;
        ++s;
    }
    if (digits == 0) return -1;
    *end_out = s;
    out = v;
    return 0;
}

bool parse_maps_file_fields(const char *p, uintptr_t &file_off, uintptr_t &dev_major,
                            uintptr_t &dev_minor, uint64_t &inode, const char **path_out) {
    if (parse_hex_uintptr(p, &p, file_off) != 0 || *p != ' ') return false;
    while (*p == ' ') ++p;
    if (parse_hex_uintptr(p, &p, dev_major) != 0 || *p != ':') return false;
    if (parse_hex_uintptr(p + 1, &p, dev_minor) != 0 || *p != ' ') return false;
    while (*p == ' ') ++p;
    if (parse_dec_u64(p, &p, inode) != 0) return false;
    if (*p != '\0' && *p != ' ' && *p != '\t') return false;
    while (*p == ' ' || *p == '\t') ++p;
    *path_out = p;
    return true;
}

bool is_excluded_elf_path(const char *pathname) {
    if (!pathname || pathname[0] != '/') return true;
    return strncmp(pathname, "/memfd:", 7) == 0 || strncmp(pathname, "/dev/", 5) == 0 ||
           strncmp(pathname, "/sys/", 5) == 0 || strncmp(pathname, "/proc/", 6) == 0 ||
           strncmp(pathname, "/acct/", 6) == 0;
}

bool has_exec_file_key(const ExecFileKey *keys, size_t count, uintptr_t dev_major,
                       uintptr_t dev_minor, uint64_t inode) {
    for (size_t i = 0; i < count; ++i) {
        if (keys[i].inode == inode && keys[i].dev_major == dev_major &&
            keys[i].dev_minor == dev_minor) {
            return true;
        }
    }
    return false;
}

void add_exec_file_key(ExecFileKey *keys, size_t &count, uintptr_t dev_major,
                       uintptr_t dev_minor, uint64_t inode) {
    if (inode == 0 || count >= kMaxExecFileKeys) return;
    if (has_exec_file_key(keys, count, dev_major, dev_minor, inode)) return;
    keys[count++] = ExecFileKey{dev_major, dev_minor, inode};
}

bool build_maps_snapshot(MapsSnapshot &snap) {
    snap.vma_count = 0;
    snap.vmas_overflowed = false;
    snap.last_vma_end = 0;
    snap.elf_count = 0;

    // Pass 1: populate sorted VMA table and record (dev, inode) of PROT_EXEC file-backed VMAs.
    // Deferring ELF header reads to Pass 2 avoids dereferencing 0-byte/truncated data mappings
    // (which would trigger SIGBUS and kernel-panic PID 1).
    size_t exec_key_count = 0;
    {
        const int fd = static_cast<int>(
            syscall(SYS_openat, AT_FDCWD, "/proc/self/maps", O_RDONLY | O_CLOEXEC, 0));
        if (fd < 0) return false;

        char buf[4224] = {};
        size_t len = 0;
        bool skip_rest_of_line = false;

        for (;;) {
            const long n = syscall(SYS_read, fd, buf + len, sizeof(buf) - 1 - len);
            if (n < 0 && errno == EINTR) continue;
            if (n > 0) len += static_cast<size_t>(n);
            buf[len] = '\0';

            char *cur = buf;
            char *nl = nullptr;
            while ((nl = static_cast<char *>(
                        memchr(cur, '\n', static_cast<size_t>(buf + len - cur)))) != nullptr) {
                *nl = '\0';
                if (!skip_rest_of_line) {
                    uintptr_t start = 0;
                    uintptr_t end = 0;
                    const char *p = nullptr;
                    if (parse_hex_uintptr(cur, &p, start) == 0 && *p == '-' &&
                        parse_hex_uintptr(p + 1, &p, end) == 0 && *p == ' ') {
                        const char *perms = p + 1;
                        if (perms[0] && perms[1] && perms[2] && perms[3] && perms[4] == ' ') {
                            int prot = 0;
                            if (perms[0] == 'r') prot |= PROT_READ;
                            if (perms[1] == 'w') prot |= PROT_WRITE;
                            if (perms[2] == 'x') prot |= PROT_EXEC;
                            insert_vma_sorted(snap, start, end, prot);

                            if ((prot & PROT_EXEC) != 0) {
                                uintptr_t file_off = 0;
                                uintptr_t dev_major = 0;
                                uintptr_t dev_minor = 0;
                                uint64_t inode = 0;
                                const char *pathname = nullptr;
                                if (parse_maps_file_fields(perms + 5, file_off, dev_major,
                                                           dev_minor, inode, &pathname) &&
                                    inode != 0 && !is_excluded_elf_path(pathname)) {
                                    add_exec_file_key(g_exec_keys, exec_key_count, dev_major,
                                                      dev_minor, inode);
                                }
                            }
                        }
                    }
                }
                skip_rest_of_line = false;
                cur = nl + 1;
            }
            const size_t rem = static_cast<size_t>(buf + len - cur);
            if (rem >= sizeof(buf) - 1) {
                skip_rest_of_line = true;
                len = 0;
            } else if (rem > 0) {
                memmove(buf, cur, rem);
                len = rem;
            } else {
                len = 0;
            }
            if (n <= 0) break;
        }
        syscall(SYS_close, fd);
    }

    if (snap.vma_count == 0) return false;

    // Pass 2: only probe ELF ident on file_off == 0 mappings whose (dev, inode) has a PROT_EXEC
    // VMA from Pass 1 (and is not under /dev/, /memfd:, /sys/, /proc/, or /acct/).
    size_t cand_count = 0;
    if (exec_key_count > 0) {
        const int fd = static_cast<int>(
            syscall(SYS_openat, AT_FDCWD, "/proc/self/maps", O_RDONLY | O_CLOEXEC, 0));
        if (fd >= 0) {
            char buf[4224] = {};
            size_t len = 0;
            bool skip_rest_of_line = false;

            for (;;) {
                const long n = syscall(SYS_read, fd, buf + len, sizeof(buf) - 1 - len);
                if (n < 0 && errno == EINTR) continue;
                if (n > 0) len += static_cast<size_t>(n);
                buf[len] = '\0';

                char *cur = buf;
                char *nl = nullptr;
                while ((nl = static_cast<char *>(
                            memchr(cur, '\n', static_cast<size_t>(buf + len - cur)))) != nullptr) {
                    *nl = '\0';
                    if (!skip_rest_of_line && cand_count < kMaxMappedElfs - 1) {
                        uintptr_t start = 0;
                        uintptr_t end = 0;
                        const char *p = nullptr;
                        if (parse_hex_uintptr(cur, &p, start) == 0 && *p == '-' &&
                            parse_hex_uintptr(p + 1, &p, end) == 0 && *p == ' ') {
                            const char *perms = p + 1;
                            if (perms[0] == 'r' && perms[1] && perms[2] && perms[3] &&
                                perms[4] == ' ' && end > start &&
                                (end - start) >= sizeof(SB_ELFW(Ehdr))) {
                                uintptr_t file_off = 0;
                                uintptr_t dev_major = 0;
                                uintptr_t dev_minor = 0;
                                uint64_t inode = 0;
                                const char *raw_path = nullptr;
                                if (parse_maps_file_fields(perms + 5, file_off, dev_major,
                                                           dev_minor, inode, &raw_path) &&
                                    file_off == 0 && inode != 0 &&
                                    has_exec_file_key(g_exec_keys, exec_key_count, dev_major,
                                                      dev_minor, inode)) {
                                    char *pathname = const_cast<char *>(raw_path);
                                    size_t plen = strlen(pathname);
                                    while (plen > 0 &&
                                           (pathname[plen - 1] == ' ' ||
                                            pathname[plen - 1] == '\t' ||
                                            pathname[plen - 1] == '\r')) {
                                        pathname[--plen] = '\0';
                                    }
                                    constexpr char kDeletedSuffix[] = " (deleted)";
                                    constexpr size_t kDeletedLen = sizeof(kDeletedSuffix) - 1;
                                    if (plen > kDeletedLen &&
                                        strcmp(pathname + plen - kDeletedLen, kDeletedSuffix) ==
                                            0) {
                                        plen -= kDeletedLen;
                                        pathname[plen] = '\0';
                                    }
                                    if (!is_excluded_elf_path(pathname) &&
                                        is_range_readable(snap, start, sizeof(SB_ELFW(Ehdr)))) {
                                        constexpr unsigned char kExpectedClass =
                                            (sizeof(void *) == 8) ? ELFCLASS64 : ELFCLASS32;
                                        const auto *ident =
                                            reinterpret_cast<const unsigned char *>(start);
                                        if (ident[EI_MAG0] == ELFMAG0 &&
                                            ident[EI_MAG1] == ELFMAG1 &&
                                            ident[EI_MAG2] == ELFMAG2 &&
                                            ident[EI_MAG3] == ELFMAG3 &&
                                            ident[EI_CLASS] == kExpectedClass) {
                                            auto &cand = g_candidates[cand_count++];
                                            cand.start = start;
                                            cand.end = end;
                                            copy_truncated(cand.path, pathname);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    skip_rest_of_line = false;
                    cur = nl + 1;
                }
                const size_t rem = static_cast<size_t>(buf + len - cur);
                if (rem >= sizeof(buf) - 1) {
                    skip_rest_of_line = true;
                    len = 0;
                } else if (rem > 0) {
                    memmove(buf, cur, rem);
                    len = rem;
                } else {
                    len = 0;
                }
                if (n <= 0) break;
            }
            syscall(SYS_close, fd);
        }
    }

    for (size_t i = 0; i < cand_count; ++i) {
        try_add_elf_from_header(snap, g_candidates[i].start, g_candidates[i].end,
                                g_candidates[i].path);
    }
    identify_main_executable(snap);
    return snap.vma_count > 0;
}

bool is_addr_inside_object(const MappedElf *info, uintptr_t addr) {
    const uintptr_t bias = info->bias;
    for (SB_ELFW(Half) i = 0; i < info->phnum; ++i) {
        const auto &ph = info->phdr[i];
        if (ph.p_type != PT_LOAD || ph.p_memsz == 0) continue;
        uintptr_t seg_start = 0;
        uintptr_t seg_end = 0;
        if (add_overflow(bias, static_cast<uintptr_t>(ph.p_vaddr), seg_start) ||
            add_overflow(seg_start, static_cast<size_t>(ph.p_memsz), seg_end)) {
            continue;
        }
        if (addr >= seg_start && addr < seg_end) return true;
    }
    return false;
}

bool should_skip_object(const MappedElf *info, uintptr_t self_base, size_t self_size,
                        uintptr_t self_code_addr) {
    if (!info || !info->phdr || info->phnum == 0) return true;
    const uintptr_t bias = info->bias;
    for (SB_ELFW(Half) i = 0; i < info->phnum; ++i) {
        const auto &ph = info->phdr[i];
        if (ph.p_type != PT_LOAD || ph.p_memsz == 0) continue;
        uintptr_t seg_start = 0;
        uintptr_t seg_end = 0;
        if (add_overflow(bias, static_cast<uintptr_t>(ph.p_vaddr), seg_start) ||
            add_overflow(seg_start, static_cast<size_t>(ph.p_memsz), seg_end)) {
            continue;
        }
        if (self_code_addr >= seg_start && self_code_addr < seg_end) return true;
        if (self_base != 0) {
            if (self_base >= seg_start && self_base < seg_end) return true;
            uintptr_t self_end = 0;
            if (self_size > 0 && !add_overflow(self_base, self_size, self_end) &&
                seg_start < self_end && seg_end > self_base) {
                return true;
            }
        }
    }
    if (info->is_main_exe) return false;

    const char *name = info->path;
    if (name[0] == '\0') return false;
    const char *base = path_basename(name);
    if (is_libc_name(name)) return true;
    if (strcmp(base, "libdl.so") == 0 || strncmp(base, "libdl.so.", 9) == 0 ||
        strcmp(base, "libdl_android.so") == 0) {
        return true;
    }
    if (strcmp(base, "linker") == 0 || strcmp(base, "linker64") == 0 ||
        strncmp(base, "ld-linux", 8) == 0 || strcmp(name, "[vdso]") == 0 ||
        strncmp(base, "linux-vdso.so", 13) == 0 || strncmp(base, "linux-gate.so", 13) == 0) {
        return true;
    }
    return false;
}

uintptr_t dyn_ptr_to_runtime(const MappedElf *info, SB_ELFW(Addr) ptr) {
    if (!ptr) return 0;
    const uintptr_t bias = info->bias;
    const uintptr_t val = static_cast<uintptr_t>(ptr);
    for (SB_ELFW(Half) i = 0; i < info->phnum; ++i) {
        const auto &ph = info->phdr[i];
        if (ph.p_type != PT_LOAD) continue;
        if (val >= ph.p_vaddr && val - ph.p_vaddr < ph.p_memsz) {
            uintptr_t rt = 0;
            return add_overflow(bias, val, rt) ? 0 : rt;
        }
    }
    if (bias != 0) {
        for (SB_ELFW(Half) i = 0; i < info->phnum; ++i) {
            const auto &ph = info->phdr[i];
            if (ph.p_type != PT_LOAD) continue;
            uintptr_t seg_start = 0;
            if (!add_overflow(bias, static_cast<uintptr_t>(ph.p_vaddr), seg_start) &&
                val >= seg_start && val - seg_start < ph.p_memsz) {
                return val;
            }
        }
    }
    uintptr_t rt = 0;
    return add_overflow(bias, val, rt) ? 0 : rt;
}

size_t readable_bytes_from(const MapsSnapshot &snap, uintptr_t addr, size_t max_bytes) {
    if (addr == 0 || max_bytes == 0) return 0;
    size_t total = 0;
    uintptr_t cur = addr;
    while (total < max_bytes) {
        VmaEntry vma{};
        if (!lookup_vma(snap, cur, vma) || (vma.prot & PROT_READ) == 0 || vma.end <= cur) {
            break;
        }
        const size_t avail = static_cast<size_t>(vma.end - cur);
        const size_t rem = max_bytes - total;
        const size_t take = avail < rem ? avail : rem;
        total += take;
        cur += take;
    }
    return total;
}

size_t gnu_hash_sym_count(const MapsSnapshot &snap, const MappedElf *info, uintptr_t hash_rt) {
    if ((hash_rt % alignof(uint32_t)) != 0) return 0;
    uintptr_t seg_end = 0;
    const uintptr_t bias = info->bias;
    for (SB_ELFW(Half) i = 0; i < info->phnum; ++i) {
        const auto &ph = info->phdr[i];
        if (ph.p_type != PT_LOAD) continue;
        uintptr_t start = 0;
        uintptr_t end = 0;
        if (add_overflow(bias, static_cast<uintptr_t>(ph.p_vaddr), start) ||
            add_overflow(start, static_cast<size_t>(ph.p_filesz), end)) {
            continue;
        }
        if (hash_rt >= start && hash_rt < end) {
            seg_end = end;
            break;
        }
    }
    if (seg_end <= hash_rt || seg_end - hash_rt < 16) return 0;
    const size_t avail = readable_bytes_from(snap, hash_rt, static_cast<size_t>(seg_end - hash_rt));
    if (avail < 16) return 0;

    const auto *hash = reinterpret_cast<const uint32_t *>(hash_rt);
    const size_t buckets = hash[0];
    const size_t symndx = hash[1];
    const size_t bloom = hash[2];
    if (!buckets || !bloom || bloom > (avail - 16) / sizeof(SB_ELFW(Addr))) return 0;
    const size_t after_bloom = 16 + bloom * sizeof(SB_ELFW(Addr));
    if (buckets > (avail - after_bloom) / sizeof(uint32_t)) return 0;
    const size_t after_buckets = after_bloom + buckets * sizeof(uint32_t);

    const auto *bucket_arr =
        reinterpret_cast<const uint32_t *>(reinterpret_cast<const uint8_t *>(hash) + after_bloom);
    const auto *chain_arr =
        reinterpret_cast<const uint32_t *>(reinterpret_cast<const uint8_t *>(hash) + after_buckets);
    const size_t max_chains = (avail - after_buckets) / sizeof(uint32_t);

    size_t max_count = symndx;
    for (size_t i = 0; i < buckets; ++i) {
        const size_t first = bucket_arr[i];
        if (!first) continue;
        if (first < symndx || first - symndx >= max_chains) return 0;
        size_t idx = first - symndx;
        do {
            if (idx >= max_chains) return 0;
        } while (!(chain_arr[idx++] & 1U));
        if (symndx + idx > max_count) max_count = symndx + idx;
    }
    return max_count;
}

struct DynInfo {
    const SB_ELFW(Sym) *symtab = nullptr;
    size_t sym_count = 0;
    const char *strtab = nullptr;
    size_t strsz = 0;
    uintptr_t jmprel = 0;
    size_t pltrelsz = 0;
    SB_ELFW(Xword) pltrel_type = 0;
    uintptr_t rela = 0;
    size_t relasz = 0;
    size_t relaent = sizeof(SB_ELFW(Rela));
    uintptr_t rel = 0;
    size_t relsz = 0;
    size_t relent = sizeof(SB_ELFW(Rel));
    uintptr_t android_rela = 0;
    size_t android_relasz = 0;
    uintptr_t android_rel = 0;
    size_t android_relsz = 0;
};

bool parse_dynamic(const MapsSnapshot &snap, const MappedElf *info, DynInfo &out) {
    const uintptr_t bias = info->bias;
    const SB_ELFW(Phdr) *dyn_phdr = nullptr;
    for (SB_ELFW(Half) i = 0; i < info->phnum; ++i) {
        if (info->phdr[i].p_type == PT_DYNAMIC) {
            dyn_phdr = &info->phdr[i];
            break;
        }
    }
    if (!dyn_phdr || dyn_phdr->p_memsz < sizeof(SB_ELFW(Dyn))) return false;
    uintptr_t dyn_addr = 0;
    if (add_overflow(bias, static_cast<uintptr_t>(dyn_phdr->p_vaddr), dyn_addr)) return false;
    if ((dyn_addr % alignof(SB_ELFW(Dyn))) != 0) return false;
    if (!is_range_readable(snap, dyn_addr, static_cast<size_t>(dyn_phdr->p_memsz))) return false;

    const auto *dyn = reinterpret_cast<const SB_ELFW(Dyn) *>(dyn_addr);
    const size_t dyn_count = static_cast<size_t>(dyn_phdr->p_memsz) / sizeof(SB_ELFW(Dyn));

    uintptr_t hash_rt = 0;
    uintptr_t gnu_hash_rt = 0;
    size_t syment = sizeof(SB_ELFW(Sym));
    for (size_t i = 0; i < dyn_count; ++i) {
        if (dyn[i].d_tag == DT_NULL) break;
        switch (dyn[i].d_tag) {
        case DT_STRTAB:
            out.strtab = reinterpret_cast<const char *>(dyn_ptr_to_runtime(info, dyn[i].d_un.d_ptr));
            break;
        case DT_STRSZ:
            out.strsz = static_cast<size_t>(dyn[i].d_un.d_val);
            break;
        case DT_SYMTAB:
            out.symtab =
                reinterpret_cast<const SB_ELFW(Sym) *>(dyn_ptr_to_runtime(info, dyn[i].d_un.d_ptr));
            break;
        case DT_SYMENT:
            syment = static_cast<size_t>(dyn[i].d_un.d_val);
            break;
        case DT_HASH:
            hash_rt = dyn_ptr_to_runtime(info, dyn[i].d_un.d_ptr);
            break;
        case DT_GNU_HASH:
            gnu_hash_rt = dyn_ptr_to_runtime(info, dyn[i].d_un.d_ptr);
            break;
        case DT_JMPREL:
            out.jmprel = dyn_ptr_to_runtime(info, dyn[i].d_un.d_ptr);
            break;
        case DT_PLTRELSZ:
            out.pltrelsz = static_cast<size_t>(dyn[i].d_un.d_val);
            break;
        case DT_PLTREL:
            out.pltrel_type = dyn[i].d_un.d_val;
            break;
        case DT_RELA:
            out.rela = dyn_ptr_to_runtime(info, dyn[i].d_un.d_ptr);
            break;
        case DT_RELASZ:
            out.relasz = static_cast<size_t>(dyn[i].d_un.d_val);
            break;
        case DT_RELAENT:
            out.relaent = static_cast<size_t>(dyn[i].d_un.d_val);
            break;
        case DT_REL:
            out.rel = dyn_ptr_to_runtime(info, dyn[i].d_un.d_ptr);
            break;
        case DT_RELSZ:
            out.relsz = static_cast<size_t>(dyn[i].d_un.d_val);
            break;
        case DT_RELENT:
            out.relent = static_cast<size_t>(dyn[i].d_un.d_val);
            break;
        case DT_ANDROID_RELA:
            out.android_rela = dyn_ptr_to_runtime(info, dyn[i].d_un.d_ptr);
            break;
        case DT_ANDROID_RELASZ:
            out.android_relasz = static_cast<size_t>(dyn[i].d_un.d_val);
            break;
        case DT_ANDROID_REL:
            out.android_rel = dyn_ptr_to_runtime(info, dyn[i].d_un.d_ptr);
            break;
        case DT_ANDROID_RELSZ:
            out.android_relsz = static_cast<size_t>(dyn[i].d_un.d_val);
            break;
        default:
            break;
        }
    }
    if (!out.symtab || !out.strtab || syment != sizeof(SB_ELFW(Sym))) return false;
    if ((reinterpret_cast<uintptr_t>(out.symtab) % alignof(SB_ELFW(Sym))) != 0) return false;
    if (out.strsz > 0 &&
        !is_range_readable(snap, reinterpret_cast<uintptr_t>(out.strtab), out.strsz)) {
        return false;
    }

    if (hash_rt && (hash_rt % alignof(uint32_t)) == 0 && is_range_readable(snap, hash_rt, 8)) {
        const auto *h = reinterpret_cast<const uint32_t *>(hash_rt);
        out.sym_count = h[1];
    }
    if (!out.sym_count && gnu_hash_rt) {
        out.sym_count = gnu_hash_sym_count(snap, info, gnu_hash_rt);
    }
    if (out.sym_count == 0) return false;

    size_t symtab_bytes = 0;
    if (mul_overflow(out.sym_count, sizeof(SB_ELFW(Sym)), symtab_bytes)) return false;
    if (!is_range_readable(snap, reinterpret_cast<uintptr_t>(out.symtab), symtab_bytes)) {
        return false;
    }
    return true;
}

const char *sym_name_safe(const MapsSnapshot &snap, const DynInfo &dyn, uint32_t sym_idx) {
    if (sym_idx >= dyn.sym_count) return nullptr;
    const uint32_t off = dyn.symtab[sym_idx].st_name;
    if (dyn.strsz > 0) {
        if (off >= dyn.strsz) return nullptr;
        const size_t avail = dyn.strsz - off;
        const char *name = dyn.strtab + off;
        if (memchr(name, '\0', avail) == nullptr) return nullptr;
        return name;
    }
    const char *name = dyn.strtab + off;
    if (!is_cstring_readable(snap, name, kMaxSymbolNameLen)) return nullptr;
    return name;
}

bool resolve_libc_symbols(const MapsSnapshot &snap, HookSpec *specs, size_t spec_count) {
    for (size_t idx = 0; idx < snap.elf_count; ++idx) {
        const auto &elf = snap.elfs[idx];
        if (!is_libc_name(elf.path)) continue;
        DynInfo dyn{};
        if (!parse_dynamic(snap, &elf, dyn)) continue;
        const uintptr_t bias = elf.bias;
        for (size_t i = 1; i < dyn.sym_count; ++i) {
            const auto &sym = dyn.symtab[i];
            if (sym.st_shndx == SHN_UNDEF || sym.st_value == 0) continue;
            const unsigned char type = sym.st_info & 0xfU;
            if (type != STT_FUNC && type != STT_NOTYPE) continue;
            const char *name = sym_name_safe(snap, dyn, static_cast<uint32_t>(i));
            if (!name || name[0] == '\0') continue;
            for (size_t k = 0; k < spec_count; ++k) {
                if (specs[k].orig_out && !*specs[k].orig_out && strcmp(name, specs[k].name) == 0) {
                    uintptr_t sym_rt = 0;
                    if (!add_overflow(bias, static_cast<uintptr_t>(sym.st_value), sym_rt)) {
                        *specs[k].orig_out = reinterpret_cast<void *>(sym_rt);
                    }
                }
            }
        }
        return true;
    }
    return false;
}

bool is_slot_in_relro_or_rw(const MappedElf *info, uintptr_t slot_addr, size_t size) {
    const uintptr_t bias = info->bias;
    for (SB_ELFW(Half) i = 0; i < info->phnum; ++i) {
        const auto &ph = info->phdr[i];
        if (ph.p_type == PT_GNU_RELRO) {
            uintptr_t start = 0;
            if (!add_overflow(bias, static_cast<uintptr_t>(ph.p_vaddr), start) &&
                slot_addr >= start && size <= ph.p_memsz &&
                slot_addr - start <= ph.p_memsz - size) {
                return true;
            }
        }
        if (ph.p_type == PT_LOAD && (ph.p_flags & PF_W)) {
            uintptr_t start = 0;
            if (!add_overflow(bias, static_cast<uintptr_t>(ph.p_vaddr), start) &&
                slot_addr >= start && size <= ph.p_memsz &&
                slot_addr - start <= ph.p_memsz - size) {
                return true;
            }
        }
    }
    return false;
}

bool has_relro(const MappedElf *info, uintptr_t page, size_t pg_sz) {
    const uintptr_t bias = info->bias;
    uintptr_t page_end = 0;
    if (add_overflow(page, pg_sz, page_end)) return false;
    for (SB_ELFW(Half) i = 0; i < info->phnum; ++i) {
        const auto &ph = info->phdr[i];
        if (ph.p_type != PT_GNU_RELRO) continue;
        uintptr_t start = 0;
        uintptr_t end = 0;
        if (add_overflow(bias, static_cast<uintptr_t>(ph.p_vaddr), start) ||
            add_overflow(start, static_cast<size_t>(ph.p_memsz), end)) {
            continue;
        }
        if (start < page_end && end > page) return true;
    }
    return false;
}

int query_page_prot(const MapsSnapshot &snap, const MappedElf *info, uintptr_t page, size_t pg_sz) {
    VmaEntry vma{};
    if (lookup_vma(snap, page, vma)) return vma.prot;
    return has_relro(info, page, pg_sz) ? PROT_READ : (PROT_READ | PROT_WRITE);
}

enum class TargetRelocMatch {
    None,
    PltOrGot,
    Absolute,
};

TargetRelocMatch classify_target_reloc(unsigned long type, bool has_addend, int64_t r_addend) {
#if defined(__aarch64__)
    if (type == R_AARCH64_JUMP_SLOT || type == R_AARCH64_GLOB_DAT) {
        return TargetRelocMatch::PltOrGot;
    }
    if (type == R_AARCH64_ABS64 && (!has_addend || r_addend == 0)) {
        return TargetRelocMatch::Absolute;
    }
    return TargetRelocMatch::None;
#elif defined(__arm__)
    if (type == R_ARM_JUMP_SLOT || type == R_ARM_GLOB_DAT) {
        return TargetRelocMatch::PltOrGot;
    }
    if (type == R_ARM_ABS32 && (!has_addend || r_addend == 0)) {
        return TargetRelocMatch::Absolute;
    }
    return TargetRelocMatch::None;
#elif defined(__x86_64__)
    if (type == R_X86_64_JUMP_SLOT || type == R_X86_64_GLOB_DAT) {
        return TargetRelocMatch::PltOrGot;
    }
    if (type == R_X86_64_64 && (!has_addend || r_addend == 0)) {
        return TargetRelocMatch::Absolute;
    }
    return TargetRelocMatch::None;
#elif defined(__i386__)
    if (type == R_386_JMP_SLOT || type == R_386_GLOB_DAT) {
        return TargetRelocMatch::PltOrGot;
    }
    if (type == R_386_32 && (!has_addend || r_addend == 0)) {
        return TargetRelocMatch::Absolute;
    }
    return TargetRelocMatch::None;
#elif defined(__riscv)
    if (type == R_RISCV_JUMP_SLOT) {
        return TargetRelocMatch::PltOrGot;
    }
    if (type == R_RISCV_64 && (!has_addend || r_addend == 0)) {
        return TargetRelocMatch::Absolute;
    }
    return TargetRelocMatch::None;
#else
    (void) type;
    (void) has_addend;
    (void) r_addend;
    return TargetRelocMatch::None;
#endif
}

bool slot_already_patched(const uintptr_t *slot) {
    for (size_t i = 0; i < g_patched_count; ++i) {
        if (g_patched[i].slot == slot) return true;
    }
    return false;
}

bool read_sleb128(const uint8_t *&p, const uint8_t *end, int64_t &out) {
    uint64_t value = 0;
    unsigned shift = 0;
    uint8_t byte = 0;
    for (;;) {
        if (p >= end) return false;
        byte = *p++;
        if (shift < 64) {
            value |= static_cast<uint64_t>(byte & 0x7fU) << shift;
        }
        shift += 7;
        if ((byte & 0x80U) == 0) break;
        if (shift >= 70) return false;
    }
    if (shift < 64 && (byte & 0x40U) != 0) {
        value |= ~uint64_t{0} << shift;
    }
    out = static_cast<int64_t>(value);
    return true;
}

bool patch_slot(const MapsSnapshot &snap, const MappedElf *info, uintptr_t slot_addr,
                TargetRelocMatch match_kind, bool has_addend, HookSpec &spec,
                InstallSummary &summary) {
    auto *slot = reinterpret_cast<uintptr_t *>(slot_addr);
    if (slot_already_patched(slot)) return true;
    if (slot_addr % sizeof(uintptr_t) != 0) return false;
    if (!is_slot_in_relro_or_rw(info, slot_addr, sizeof(uintptr_t))) return false;
    if (!is_range_readable(snap, slot_addr, sizeof(uintptr_t))) return false;

    const uintptr_t old_val = __atomic_load_n(slot, __ATOMIC_RELAXED);
    const uintptr_t new_val = reinterpret_cast<uintptr_t>(spec.replacement);
    if (old_val == new_val) return true;

    // On REL (implicit-addend) targets, skip ABS relocations whose resolved value does not match
    // the known libc symbol address (e.g. non-zero implicit addend).
    if (match_kind == TargetRelocMatch::Absolute && !has_addend && spec.orig_out &&
        *spec.orig_out != nullptr && old_val != reinterpret_cast<uintptr_t>(*spec.orig_out)) {
        return false;
    }

    if (g_patched_count >= kMaxPatchedSlots) {
        summary.slot_table_overflow = true;
        return false;
    }

    const size_t pg_sz = get_page_size();
    const uintptr_t page = slot_addr & ~(static_cast<uintptr_t>(pg_sz) - 1U);
    const int orig_prot = query_page_prot(snap, info, page, pg_sz);
    const bool need_mprotect = (orig_prot & PROT_WRITE) == 0;
    const int write_prot = orig_prot | PROT_READ | PROT_WRITE;
    if (need_mprotect &&
        syscall(SYS_mprotect, reinterpret_cast<void *>(page), pg_sz, write_prot) != 0) {
        return false;
    }

    if (spec.orig_out && *spec.orig_out == nullptr && old_val != 0 &&
        !is_addr_inside_object(info, old_val)) {
        *spec.orig_out = reinterpret_cast<void *>(old_val);
    }

    __atomic_store_n(slot, new_val, __ATOMIC_RELEASE);
    if (need_mprotect) {
        (void) syscall(SYS_mprotect, reinterpret_cast<void *>(page), pg_sz, orig_prot);
    }
    g_patched[g_patched_count++] = PatchedSlot{slot, old_val, page, orig_prot};
    if (info->is_main_exe) {
        ++spec.patched_main_count;
        ++summary.main_patched_slots;
    } else {
        ++spec.patched_shared_count;
        ++summary.shared_patched_slots;
    }
    return true;
}

struct RelocPatchCtx {
    const MapsSnapshot *snap;
    const MappedElf *info;
    const DynInfo *dyn;
    HookSpec *specs;
    size_t spec_count;
    InstallSummary *summary;
};

void handle_decoded_reloc(const DecodedReloc &reloc, void *raw_ctx) {
    auto *ctx = static_cast<RelocPatchCtx *>(raw_ctx);
#if defined(__LP64__)
    const uint32_t sym_idx = static_cast<uint32_t>(ELF64_R_SYM(reloc.r_info));
    const unsigned long type = static_cast<unsigned long>(ELF64_R_TYPE(reloc.r_info));
#else
    const uint32_t sym_idx =
        static_cast<uint32_t>(ELF32_R_SYM(static_cast<Elf32_Word>(reloc.r_info)));
    const unsigned long type =
        static_cast<unsigned long>(ELF32_R_TYPE(static_cast<Elf32_Word>(reloc.r_info)));
#endif
    if (sym_idx == 0) return;
    const TargetRelocMatch match = classify_target_reloc(type, reloc.has_addend, reloc.r_addend);
    if (match == TargetRelocMatch::None) return;

    const char *name = sym_name_safe(*ctx->snap, *ctx->dyn, sym_idx);
    if (!name || name[0] == '\0') return;
    for (size_t k = 0; k < ctx->spec_count; ++k) {
        if (strcmp(name, ctx->specs[k].name) == 0) {
            uintptr_t slot_addr = 0;
            if (!add_overflow(ctx->info->bias, reloc.r_offset, slot_addr)) {
                (void) patch_slot(*ctx->snap, ctx->info, slot_addr, match, reloc.has_addend,
                                  ctx->specs[k], *ctx->summary);
            }
            break;
        }
    }
}

template <typename RelT>
void scan_reloc_table(RelocPatchCtx &ctx, uintptr_t table_addr, size_t table_sz, size_t ent_sz) {
    if (!table_addr || !table_sz || ent_sz < sizeof(RelT)) return;
    if (!is_range_readable(*ctx.snap, table_addr, table_sz)) return;
    for (size_t off = 0; off + sizeof(RelT) <= table_sz; off += ent_sz) {
        const auto *rel = reinterpret_cast<const RelT *>(table_addr + off);
        DecodedReloc decoded{};
        decoded.r_offset = static_cast<uintptr_t>(rel->r_offset);
        decoded.r_info = static_cast<uint64_t>(rel->r_info);
        if constexpr (sizeof(RelT) == sizeof(SB_ELFW(Rela))) {
            decoded.has_addend = true;
            decoded.r_addend = static_cast<int64_t>(rel->r_addend);
        } else {
            decoded.has_addend = false;
            decoded.r_addend = 0;
        }
        handle_decoded_reloc(decoded, &ctx);
    }
}

void patch_module(const MapsSnapshot &snap, const MappedElf *info, uintptr_t self_base,
                  size_t self_size, uintptr_t self_code_addr, HookSpec *specs, size_t spec_count,
                  InstallSummary &summary) {
    if (should_skip_object(info, self_base, self_size, self_code_addr)) return;
    DynInfo dyn{};
    if (!parse_dynamic(snap, info, dyn)) return;

    RelocPatchCtx ctx{&snap, info, &dyn, specs, spec_count, &summary};
    if (dyn.jmprel && dyn.pltrelsz) {
        if (dyn.pltrel_type == DT_RELA) {
            scan_reloc_table<SB_ELFW(Rela)>(ctx, dyn.jmprel, dyn.pltrelsz, sizeof(SB_ELFW(Rela)));
        } else if (dyn.pltrel_type == DT_REL) {
            scan_reloc_table<SB_ELFW(Rel)>(ctx, dyn.jmprel, dyn.pltrelsz, sizeof(SB_ELFW(Rel)));
        }
    }
    if (dyn.rela && dyn.relasz) {
        scan_reloc_table<SB_ELFW(Rela)>(ctx, dyn.rela, dyn.relasz, dyn.relaent);
    }
    if (dyn.rel && dyn.relsz) {
        scan_reloc_table<SB_ELFW(Rel)>(ctx, dyn.rel, dyn.relsz, dyn.relent);
    }
    if (dyn.android_rela && dyn.android_relasz &&
        is_range_readable(snap, dyn.android_rela, dyn.android_relasz)) {
        (void) decode_aps2_relocs(reinterpret_cast<const uint8_t *>(dyn.android_rela),
                                  dyn.android_relasz, true, &handle_decoded_reloc, &ctx);
    }
    if (dyn.android_rel && dyn.android_relsz &&
        is_range_readable(snap, dyn.android_rel, dyn.android_relsz)) {
        (void) decode_aps2_relocs(reinterpret_cast<const uint8_t *>(dyn.android_rel),
                                  dyn.android_relsz, false, &handle_decoded_reloc, &ctx);
    }
}

}  // namespace

bool decode_aps2_relocs(const uint8_t *data, size_t size, bool is_rela, RelocCallback cb,
                        void *ctx) {
    if (!data || !cb || size < 4) return false;
    if (data[0] != 'A' || data[1] != 'P' || data[2] != 'S' || data[3] != '2') return false;

    const uint8_t *p = data + 4;
    const uint8_t *const end = data + size;

    int64_t reloc_count_raw = 0;
    int64_t init_offset_raw = 0;
    if (!read_sleb128(p, end, reloc_count_raw) || reloc_count_raw < 0) return false;
    if (!read_sleb128(p, end, init_offset_raw)) return false;

    const uint64_t total_relocs = static_cast<uint64_t>(reloc_count_raw);
    uint64_t cur_offset = static_cast<uint64_t>(init_offset_raw);
    uint64_t cur_info = 0;
    int64_t cur_addend = 0;
    uint64_t emitted = 0;

    while (emitted < total_relocs) {
        int64_t group_size_raw = 0;
        int64_t group_flags_raw = 0;
        if (!read_sleb128(p, end, group_size_raw) || group_size_raw <= 0) return false;
        if (!read_sleb128(p, end, group_flags_raw)) return false;

        const uint64_t group_size = static_cast<uint64_t>(group_size_raw);
        if (group_size > total_relocs - emitted) return false;

        const uint64_t flags = static_cast<uint64_t>(group_flags_raw);
        const bool grouped_by_info = (flags & kRelocGroupedByInfo) != 0;
        const bool grouped_by_offset_delta = (flags & kRelocGroupedByOffsetDelta) != 0;
        const bool grouped_by_addend = (flags & kRelocGroupedByAddend) != 0;
        const bool group_has_addend = (flags & kRelocGroupHasAddend) != 0;

        int64_t group_offset_delta = 0;
        if (grouped_by_offset_delta && !read_sleb128(p, end, group_offset_delta)) return false;
        if (grouped_by_info) {
            int64_t info_val = 0;
            if (!read_sleb128(p, end, info_val)) return false;
            cur_info = static_cast<uint64_t>(info_val);
        }
        if (group_has_addend && grouped_by_addend) {
            int64_t addend_delta = 0;
            if (!read_sleb128(p, end, addend_delta)) return false;
            cur_addend = static_cast<int64_t>(static_cast<uint64_t>(cur_addend) +
                                              static_cast<uint64_t>(addend_delta));
        } else if (!group_has_addend) {
            cur_addend = 0;
        }

        for (uint64_t i = 0; i < group_size; ++i) {
            int64_t offset_delta = group_offset_delta;
            if (!grouped_by_offset_delta && !read_sleb128(p, end, offset_delta)) return false;
            cur_offset += static_cast<uint64_t>(offset_delta);

            if (!grouped_by_info) {
                int64_t info_val = 0;
                if (!read_sleb128(p, end, info_val)) return false;
                cur_info = static_cast<uint64_t>(info_val);
            }
            if (group_has_addend && !grouped_by_addend) {
                int64_t addend_delta = 0;
                if (!read_sleb128(p, end, addend_delta)) return false;
                cur_addend = static_cast<int64_t>(static_cast<uint64_t>(cur_addend) +
                                                  static_cast<uint64_t>(addend_delta));
            }

            DecodedReloc reloc{};
            reloc.r_offset = static_cast<uintptr_t>(cur_offset);
            reloc.r_info = cur_info;
            reloc.has_addend = is_rela;
            reloc.r_addend = is_rela ? cur_addend : 0;
            cb(reloc, ctx);
        }
        emitted += group_size;
    }
    return true;
}

bool install_plt_hooks(uintptr_t self_base, size_t self_size, HookSpec *specs, size_t spec_count,
                       InstallSummary *summary_out) {
    InstallSummary summary{};
    if (!specs || spec_count == 0) {
        if (summary_out) *summary_out = summary;
        return false;
    }
    for (size_t i = 0; i < spec_count; ++i) {
        specs[i].patched_main_count = 0;
        specs[i].patched_shared_count = 0;
    }

    if (!build_maps_snapshot(g_snapshot)) {
        if (summary_out) *summary_out = summary;
        return false;
    }

    for (size_t i = 0; i < g_snapshot.elf_count; ++i) {
        if (g_snapshot.elfs[i].is_main_exe) {
            summary.main_exe_found = true;
            break;
        }
    }

    summary.libc_found = resolve_libc_symbols(g_snapshot, specs, spec_count);
    if (!summary.libc_found) {
        if (summary_out) *summary_out = summary;
        return false;
    }

    const uintptr_t self_code_addr = reinterpret_cast<uintptr_t>(&install_plt_hooks);
    for (size_t i = 0; i < g_snapshot.elf_count; ++i) {
        patch_module(g_snapshot, &g_snapshot.elfs[i], self_base, self_size, self_code_addr, specs,
                     spec_count, summary);
    }

    if (summary_out) *summary_out = summary;
    return !summary.slot_table_overflow && g_patched_count > 0;
}

bool rollback_plt_hooks() {
    const size_t pg_sz = get_page_size();
    bool all_ok = true;
    while (g_patched_count > 0) {
        const auto &entry = g_patched[--g_patched_count];
        const bool need_mprotect = (entry.orig_prot & PROT_WRITE) == 0;
        const int write_prot = entry.orig_prot | PROT_READ | PROT_WRITE;
        if (!need_mprotect ||
            syscall(SYS_mprotect, reinterpret_cast<void *>(entry.page), pg_sz, write_prot) == 0) {
            __atomic_store_n(entry.slot, entry.old_val, __ATOMIC_RELEASE);
            if (need_mprotect) {
                (void) syscall(SYS_mprotect, reinterpret_cast<void *>(entry.page), pg_sz,
                               entry.orig_prot);
            }
        } else {
            all_ok = false;
        }
    }
    return all_ok;
}

}  // namespace init_bridge
