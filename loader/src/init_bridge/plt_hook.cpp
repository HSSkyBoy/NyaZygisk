#include "plt_hook.hpp"

#include <elf.h>
#include <fcntl.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <cstring>

#if defined(__LP64__)
#define SB_ELFW(type) Elf64_##type
#else
#define SB_ELFW(type) Elf32_##type
#endif

#if defined(__riscv)
#ifndef R_RISCV_64
#define R_RISCV_64 2
#endif
#ifndef R_RISCV_JUMP_SLOT
#define R_RISCV_JUMP_SLOT 5
#endif
#endif

namespace init_bridge {
namespace {

constexpr size_t kMaxPatchedSlots = 512;

struct PatchedSlot {
    uintptr_t *slot;
    uintptr_t old_val;
    uintptr_t page;
    int orig_prot;
};

struct LoadedObject {
    uintptr_t dlpi_addr;
    const char *dlpi_name;
    const SB_ELFW(Phdr) *dlpi_phdr;
    SB_ELFW(Half) dlpi_phnum;
};

PatchedSlot g_patched[kMaxPatchedSlots] = {};
size_t g_patched_count = 0;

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

bool should_skip_object(const LoadedObject *info, uintptr_t self_base, size_t self_size) {
    if (!info || !info->dlpi_phdr || info->dlpi_phnum == 0) return true;
    const uintptr_t bias = info->dlpi_addr;
    for (SB_ELFW(Half) i = 0; i < info->dlpi_phnum; ++i) {
        const auto &ph = info->dlpi_phdr[i];
        if (ph.p_type != PT_LOAD) continue;
        const uintptr_t seg_start = bias + ph.p_vaddr;
        const uintptr_t seg_end = seg_start + ph.p_memsz;
        if (self_base != 0) {
            if (self_base >= seg_start && self_base < seg_end) return true;
            if (self_size > 0 && seg_start < self_base + self_size && seg_end > self_base) {
                return true;
            }
        }
    }
    const char *name = info->dlpi_name;
    if (!name || name[0] == '\0') return false;  // Main executable (e.g. /system/bin/init).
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

uintptr_t dyn_ptr_to_runtime(const LoadedObject *info, SB_ELFW(Addr) ptr) {
    if (!ptr) return 0;
    const uintptr_t bias = info->dlpi_addr;
    const uintptr_t val = static_cast<uintptr_t>(ptr);
    for (SB_ELFW(Half) i = 0; i < info->dlpi_phnum; ++i) {
        const auto &ph = info->dlpi_phdr[i];
        if (ph.p_type != PT_LOAD) continue;
        if (val >= ph.p_vaddr && val - ph.p_vaddr < ph.p_memsz) {
            return bias + val;
        }
    }
    if (bias != 0) {
        for (SB_ELFW(Half) i = 0; i < info->dlpi_phnum; ++i) {
            const auto &ph = info->dlpi_phdr[i];
            if (ph.p_type != PT_LOAD) continue;
            const uintptr_t seg_start = bias + ph.p_vaddr;
            if (val >= seg_start && val - seg_start < ph.p_memsz) {
                return val;
            }
        }
    }
    return bias + val;
}

size_t gnu_hash_sym_count(const uint32_t *hash, const LoadedObject *info, uintptr_t hash_rt) {
    // Bound reads by containing PT_LOAD segment.
    uintptr_t seg_end = 0;
    const uintptr_t bias = info->dlpi_addr;
    for (SB_ELFW(Half) i = 0; i < info->dlpi_phnum; ++i) {
        const auto &ph = info->dlpi_phdr[i];
        if (ph.p_type != PT_LOAD) continue;
        const uintptr_t start = bias + ph.p_vaddr;
        const uintptr_t end = start + ph.p_filesz;
        if (hash_rt >= start && hash_rt < end) {
            seg_end = end;
            break;
        }
    }
    if (seg_end <= hash_rt || seg_end - hash_rt < 16) return 0;
    const size_t avail = static_cast<size_t>(seg_end - hash_rt);
    const size_t buckets = hash[0];
    const size_t symndx = hash[1];
    const size_t bloom = hash[2];
    if (!buckets || !bloom || bloom > (avail - 16) / sizeof(SB_ELFW(Addr))) return 0;
    const size_t after_bloom = 16 + bloom * sizeof(SB_ELFW(Addr));
    if (buckets > (avail - after_bloom) / sizeof(uint32_t)) return 0;
    const size_t after_buckets = after_bloom + buckets * sizeof(uint32_t);
    const uint32_t *bucket_arr =
        reinterpret_cast<const uint32_t *>(reinterpret_cast<const uint8_t *>(hash) + after_bloom);
    const uint32_t *chain_arr =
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
};

bool parse_dynamic(const LoadedObject *info, DynInfo &out) {
    const uintptr_t bias = info->dlpi_addr;
    const SB_ELFW(Phdr) *dyn_phdr = nullptr;
    for (SB_ELFW(Half) i = 0; i < info->dlpi_phnum; ++i) {
        if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
            dyn_phdr = &info->dlpi_phdr[i];
            break;
        }
    }
    if (!dyn_phdr || dyn_phdr->p_memsz == 0) return false;
    const auto *dyn = reinterpret_cast<const SB_ELFW(Dyn) *>(bias + dyn_phdr->p_vaddr);
    const size_t dyn_count = dyn_phdr->p_memsz / sizeof(SB_ELFW(Dyn));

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
        default:
            break;
        }
    }
    if (!out.symtab || !out.strtab || syment != sizeof(SB_ELFW(Sym))) return false;
    if (hash_rt) {
        const auto *h = reinterpret_cast<const uint32_t *>(hash_rt);
        out.sym_count = h[1];
    }
    if (!out.sym_count && gnu_hash_rt) {
        out.sym_count =
            gnu_hash_sym_count(reinterpret_cast<const uint32_t *>(gnu_hash_rt), info, gnu_hash_rt);
    }
    return out.sym_count > 0;
}

const char *sym_name_safe(const DynInfo &dyn, uint32_t sym_idx) {
    if (sym_idx >= dyn.sym_count) return nullptr;
    const uint32_t off = dyn.symtab[sym_idx].st_name;
    if (dyn.strsz && off >= dyn.strsz) return nullptr;
    return dyn.strtab + off;
}

struct ResolveCtx {
    HookSpec *specs;
    size_t spec_count;
};

int resolve_libc_cb(const LoadedObject *info, void *data) {
    if (!info || !info->dlpi_name || !is_libc_name(info->dlpi_name)) return 0;
    DynInfo dyn{};
    if (!parse_dynamic(info, dyn)) return 0;
    auto *ctx = static_cast<ResolveCtx *>(data);
    const uintptr_t bias = info->dlpi_addr;
    for (size_t i = 1; i < dyn.sym_count; ++i) {
        const auto &sym = dyn.symtab[i];
        if (sym.st_shndx == SHN_UNDEF || sym.st_value == 0) continue;
        const unsigned char type = sym.st_info & 0xfU;
        if (type != STT_FUNC && type != STT_NOTYPE) continue;
        const char *name = sym_name_safe(dyn, static_cast<uint32_t>(i));
        if (!name || name[0] == '\0') continue;
        for (size_t k = 0; k < ctx->spec_count; ++k) {
            if (ctx->specs[k].orig_out && !*ctx->specs[k].orig_out &&
                strcmp(name, ctx->specs[k].name) == 0) {
                *ctx->specs[k].orig_out = reinterpret_cast<void *>(bias + sym.st_value);
            }
        }
    }
    return 1;
}

bool is_slot_in_relro_or_rw(const LoadedObject *info, uintptr_t slot_addr, size_t size) {
    const uintptr_t bias = info->dlpi_addr;
    for (SB_ELFW(Half) i = 0; i < info->dlpi_phnum; ++i) {
        const auto &ph = info->dlpi_phdr[i];
        if (ph.p_type == PT_GNU_RELRO) {
            const uintptr_t start = bias + ph.p_vaddr;
            if (slot_addr >= start && size <= ph.p_memsz &&
                slot_addr - start <= ph.p_memsz - size) {
                return true;
            }
        }
        if (ph.p_type == PT_LOAD && (ph.p_flags & PF_W)) {
            const uintptr_t start = bias + ph.p_vaddr;
            if (slot_addr >= start && size <= ph.p_memsz && slot_addr - start <= ph.p_memsz - size) {
                return true;
            }
        }
    }
    return false;
}

bool has_relro(const LoadedObject *info, uintptr_t page, size_t pg_sz) {
    const uintptr_t bias = info->dlpi_addr;
    for (SB_ELFW(Half) i = 0; i < info->dlpi_phnum; ++i) {
        const auto &ph = info->dlpi_phdr[i];
        if (ph.p_type != PT_GNU_RELRO) continue;
        const uintptr_t start = bias + ph.p_vaddr;
        const uintptr_t end = start + ph.p_memsz;
        if (start < page + pg_sz && end > page) return true;
    }
    return false;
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

int query_vma_prot_raw(uintptr_t addr) {
    const int fd =
        static_cast<int>(syscall(SYS_openat, AT_FDCWD, "/proc/self/maps", O_RDONLY | O_CLOEXEC, 0));
    if (fd < 0) return -1;

    char buf[4224] = {};
    size_t len = 0;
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
            uintptr_t start = 0, end = 0;
            const char *p = nullptr;
            if (parse_hex_uintptr(cur, &p, start) == 0 && *p == '-' &&
                parse_hex_uintptr(p + 1, &p, end) == 0 && *p == ' ' && addr >= start &&
                addr < end) {
                int prot = 0;
                if (p[1] == 'r') prot |= PROT_READ;
                if (p[2] == 'w') prot |= PROT_WRITE;
                if (p[3] == 'x') prot |= PROT_EXEC;
                syscall(SYS_close, fd);
                return prot;
            }
            cur = nl + 1;
        }
        const size_t rem = static_cast<size_t>(buf + len - cur);
        if (rem > 0 && rem < sizeof(buf) - 1) {
            memmove(buf, cur, rem);
            len = rem;
        } else {
            len = 0;
        }
        if (n <= 0) break;
    }
    syscall(SYS_close, fd);
    return -1;
}

int query_page_prot(const LoadedObject *info, uintptr_t page, size_t pg_sz) {
    const int prot = query_vma_prot_raw(page);
    if (prot >= 0) return prot;
    return has_relro(info, page, pg_sz) ? PROT_READ : (PROT_READ | PROT_WRITE);
}

int iterate_loaded_objects(int (*cb)(const LoadedObject *, void *), void *data) {
    const int fd =
        static_cast<int>(syscall(SYS_openat, AT_FDCWD, "/proc/self/maps", O_RDONLY | O_CLOEXEC, 0));
    if (fd < 0) return 0;

    constexpr size_t kMaxSeenBiases = 256;
    uintptr_t seen_biases[kMaxSeenBiases] = {};
    size_t seen_count = 0;

    char buf[4224] = {};
    size_t len = 0;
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

            uintptr_t start = 0;
            uintptr_t end = 0;
            const char *p = nullptr;
            if (parse_hex_uintptr(cur, &p, start) != 0 || *p != '-' ||
                parse_hex_uintptr(p + 1, &p, end) != 0 || *p != ' ') {
                cur = nl + 1;
                continue;
            }
            const char *perms = p + 1;
            if (!perms[0] || !perms[1] || !perms[2] || !perms[3] || perms[4] != ' ' ||
                perms[0] != 'r') {
                cur = nl + 1;
                continue;
            }
            uintptr_t file_off = 0;
            if (parse_hex_uintptr(perms + 5, &p, file_off) != 0 || file_off != 0 || *p != ' ') {
                cur = nl + 1;
                continue;
            }
            while (*p == ' ') ++p;
            while (*p && *p != ' ') ++p;  // dev
            while (*p == ' ') ++p;
            const char *inode_start = p;
            while (*p && *p != ' ') ++p;  // inode
            const size_t inode_len = static_cast<size_t>(p - inode_start);
            if (inode_len == 0 || (inode_len == 1 && inode_start[0] == '0')) {
                cur = nl + 1;
                continue;
            }
            while (*p == ' ' || *p == '\t') ++p;
            char *pathname = const_cast<char *>(p);
            size_t plen = strlen(pathname);
            while (plen > 0 && (pathname[plen - 1] == ' ' || pathname[plen - 1] == '\t' ||
                                pathname[plen - 1] == '\r')) {
                pathname[--plen] = '\0';
            }
            constexpr char kDeletedSuffix[] = " (deleted)";
            constexpr size_t kDeletedLen = sizeof(kDeletedSuffix) - 1;
            if (plen > kDeletedLen &&
                strcmp(pathname + plen - kDeletedLen, kDeletedSuffix) == 0) {
                plen -= kDeletedLen;
                pathname[plen] = '\0';
            }
            if (pathname[0] != '/' || strncmp(pathname, "/memfd:", 7) == 0 ||
                strncmp(pathname, "/dev/", 5) == 0) {
                cur = nl + 1;
                continue;
            }

            if (end <= start || (end - start) < sizeof(SB_ELFW(Ehdr))) {
                cur = nl + 1;
                continue;
            }
            const size_t map_size = static_cast<size_t>(end - start);
            const auto *ehdr = reinterpret_cast<const SB_ELFW(Ehdr) *>(start);
            constexpr unsigned char kExpectedClass = (sizeof(void *) == 8) ? ELFCLASS64 : ELFCLASS32;
            if (ehdr->e_ident[EI_MAG0] != ELFMAG0 || ehdr->e_ident[EI_MAG1] != ELFMAG1 ||
                ehdr->e_ident[EI_MAG2] != ELFMAG2 || ehdr->e_ident[EI_MAG3] != ELFMAG3 ||
                ehdr->e_ident[EI_CLASS] != kExpectedClass ||
                ehdr->e_ident[EI_DATA] != ELFDATA2LSB ||
                (ehdr->e_type != ET_DYN && ehdr->e_type != ET_EXEC) ||
                ehdr->e_phentsize != sizeof(SB_ELFW(Phdr)) || ehdr->e_phnum == 0 ||
                ehdr->e_phnum > 64 || ehdr->e_phoff >= map_size ||
                (ehdr->e_phoff % alignof(SB_ELFW(Phdr))) != 0 ||
                static_cast<size_t>(ehdr->e_phnum) * sizeof(SB_ELFW(Phdr)) >
                    map_size - ehdr->e_phoff) {
                cur = nl + 1;
                continue;
            }

            const auto *phdr = reinterpret_cast<const SB_ELFW(Phdr) *>(start + ehdr->e_phoff);
            bool have_bias = false;
            uintptr_t bias = 0;
            for (SB_ELFW(Half) i = 0; i < ehdr->e_phnum; ++i) {
                if (phdr[i].p_type == PT_PHDR) {
                    bias = reinterpret_cast<uintptr_t>(phdr) - phdr[i].p_vaddr;
                    have_bias = true;
                    break;
                }
            }
            if (!have_bias) {
                for (SB_ELFW(Half) i = 0; i < ehdr->e_phnum; ++i) {
                    if (phdr[i].p_type == PT_LOAD && phdr[i].p_offset == 0) {
                        bias = start - phdr[i].p_vaddr;
                        have_bias = true;
                        break;
                    }
                }
            }
            if (!have_bias) {
                cur = nl + 1;
                continue;
            }

            bool seen = false;
            for (size_t i = 0; i < seen_count; ++i) {
                if (seen_biases[i] == bias) {
                    seen = true;
                    break;
                }
            }
            if (seen) {
                cur = nl + 1;
                continue;
            }

            const SB_ELFW(Phdr) *dyn_phdr = nullptr;
            bool has_exec_load = false;
            bool all_loads_mapped = true;
            for (SB_ELFW(Half) i = 0; i < ehdr->e_phnum; ++i) {
                const auto &ph = phdr[i];
                if (ph.p_type == PT_DYNAMIC && ph.p_memsz >= sizeof(SB_ELFW(Dyn))) {
                    dyn_phdr = &ph;
                } else if (ph.p_type == PT_LOAD && ph.p_memsz > 0) {
                    const int seg_prot = query_vma_prot_raw(bias + ph.p_vaddr);
                    if (seg_prot < 0) {
                        all_loads_mapped = false;
                        break;
                    }
                    if ((ph.p_flags & PF_X) && (seg_prot & PROT_EXEC)) {
                        has_exec_load = true;
                    }
                }
            }
            if (!all_loads_mapped || !has_exec_load || !dyn_phdr) {
                cur = nl + 1;
                continue;
            }
            const int dyn_prot = query_vma_prot_raw(bias + dyn_phdr->p_vaddr);
            if (dyn_prot < 0 || (dyn_prot & PROT_READ) == 0) {
                cur = nl + 1;
                continue;
            }

            if (seen_count < kMaxSeenBiases) {
                seen_biases[seen_count++] = bias;
            }
            LoadedObject obj{bias, pathname, phdr, ehdr->e_phnum};
            const int rc = cb(&obj, data);
            if (rc != 0) {
                syscall(SYS_close, fd);
                return rc;
            }

            cur = nl + 1;
        }
        const size_t rem = static_cast<size_t>(buf + len - cur);
        if (rem > 0 && rem < sizeof(buf) - 1) {
            memmove(buf, cur, rem);
            len = rem;
        } else {
            len = 0;
        }
        if (n <= 0) break;
    }
    syscall(SYS_close, fd);
    return 0;
}

bool is_target_reloc(unsigned long type, bool has_addend, int64_t r_addend) {
#if defined(__aarch64__)
    (void) has_addend;
    (void) r_addend;
    return type == R_AARCH64_JUMP_SLOT || type == R_AARCH64_GLOB_DAT;
#elif defined(__arm__)
    (void) has_addend;
    (void) r_addend;
    return type == R_ARM_JUMP_SLOT || type == R_ARM_GLOB_DAT;
#elif defined(__x86_64__)
    (void) has_addend;
    (void) r_addend;
    return type == R_X86_64_JUMP_SLOT || type == R_X86_64_GLOB_DAT;
#elif defined(__i386__)
    (void) has_addend;
    (void) r_addend;
    return type == R_386_JMP_SLOT || type == R_386_GLOB_DAT;
#elif defined(__riscv)
    return type == R_RISCV_JUMP_SLOT || (type == R_RISCV_64 && (!has_addend || r_addend == 0));
#else
    (void) type;
    (void) has_addend;
    (void) r_addend;
    return false;
#endif
}

bool slot_already_patched(const uintptr_t *slot) {
    for (size_t i = 0; i < g_patched_count; ++i) {
        if (g_patched[i].slot == slot) return true;
    }
    return false;
}

bool patch_slot(const LoadedObject *info, uintptr_t slot_addr, HookSpec &spec) {
    auto *slot = reinterpret_cast<uintptr_t *>(slot_addr);
    if (slot_already_patched(slot)) return true;
    if (g_patched_count >= kMaxPatchedSlots) return false;
    if (slot_addr % sizeof(uintptr_t) != 0) return false;
    if (!is_slot_in_relro_or_rw(info, slot_addr, sizeof(uintptr_t))) return false;

    const size_t pg_sz = get_page_size();
    const uintptr_t page = slot_addr & ~(static_cast<uintptr_t>(pg_sz) - 1U);
    const int orig_prot = query_page_prot(info, page, pg_sz);
    const bool need_mprotect = (orig_prot & PROT_WRITE) == 0;
    if (need_mprotect &&
        syscall(SYS_mprotect, reinterpret_cast<void *>(page), pg_sz, PROT_READ | PROT_WRITE) != 0) {
        return false;
    }
    const uintptr_t old_val = __atomic_load_n(slot, __ATOMIC_RELAXED);
    const uintptr_t new_val = reinterpret_cast<uintptr_t>(spec.replacement);
    __atomic_store_n(slot, new_val, __ATOMIC_RELEASE);
    if (need_mprotect) {
        (void) syscall(SYS_mprotect, reinterpret_cast<void *>(page), pg_sz, orig_prot);
    }
    g_patched[g_patched_count++] = PatchedSlot{slot, old_val, page, orig_prot};
    ++spec.patched_count;
    return true;
}

template <typename RelT>
void scan_reloc_table(const LoadedObject *info, const DynInfo &dyn, uintptr_t table_addr,
                      size_t table_sz, size_t ent_sz, HookSpec *specs, size_t spec_count) {
    if (!table_addr || !table_sz || ent_sz < sizeof(RelT)) return;
    const uintptr_t bias = info->dlpi_addr;
    for (size_t off = 0; off + sizeof(RelT) <= table_sz; off += ent_sz) {
        const auto *rel = reinterpret_cast<const RelT *>(table_addr + off);
#if defined(__LP64__)
        const uint32_t sym_idx = static_cast<uint32_t>(ELF64_R_SYM(rel->r_info));
        const unsigned long type = static_cast<unsigned long>(ELF64_R_TYPE(rel->r_info));
#else
        const uint32_t sym_idx = static_cast<uint32_t>(ELF32_R_SYM(rel->r_info));
        const unsigned long type = static_cast<unsigned long>(ELF32_R_TYPE(rel->r_info));
#endif
        bool has_addend = false;
        int64_t r_addend = 0;
        if constexpr (sizeof(RelT) == sizeof(SB_ELFW(Rela))) {
            has_addend = true;
            r_addend = static_cast<int64_t>(rel->r_addend);
        }
        if (sym_idx == 0 || !is_target_reloc(type, has_addend, r_addend)) continue;
        const char *name = sym_name_safe(dyn, sym_idx);
        if (!name || name[0] == '\0') continue;
        for (size_t k = 0; k < spec_count; ++k) {
            if (strcmp(name, specs[k].name) == 0) {
                (void) patch_slot(info, bias + rel->r_offset, specs[k]);
                break;
            }
        }
    }
}

struct PatchCtx {
    uintptr_t self_base;
    size_t self_size;
    HookSpec *specs;
    size_t spec_count;
};

int patch_module_cb(const LoadedObject *info, void *data) {
    auto *ctx = static_cast<PatchCtx *>(data);
    if (should_skip_object(info, ctx->self_base, ctx->self_size)) return 0;
    DynInfo dyn{};
    if (!parse_dynamic(info, dyn)) return 0;

    if (dyn.jmprel && dyn.pltrelsz) {
        if (dyn.pltrel_type == DT_RELA) {
            scan_reloc_table<SB_ELFW(Rela)>(info, dyn, dyn.jmprel, dyn.pltrelsz,
                                            sizeof(SB_ELFW(Rela)), ctx->specs, ctx->spec_count);
        } else if (dyn.pltrel_type == DT_REL) {
            scan_reloc_table<SB_ELFW(Rel)>(info, dyn, dyn.jmprel, dyn.pltrelsz,
                                           sizeof(SB_ELFW(Rel)), ctx->specs, ctx->spec_count);
        }
    }
    if (dyn.rela && dyn.relasz) {
        scan_reloc_table<SB_ELFW(Rela)>(info, dyn, dyn.rela, dyn.relasz, dyn.relaent, ctx->specs,
                                        ctx->spec_count);
    }
    if (dyn.rel && dyn.relsz) {
        scan_reloc_table<SB_ELFW(Rel)>(info, dyn, dyn.rel, dyn.relsz, dyn.relent, ctx->specs,
                                       ctx->spec_count);
    }
    return 0;
}

}  // namespace

bool install_plt_hooks(uintptr_t self_base, size_t self_size, HookSpec *specs, size_t spec_count) {
    if (!specs || spec_count == 0) return false;
    for (size_t i = 0; i < spec_count; ++i) {
        specs[i].patched_count = 0;
    }
    ResolveCtx resolve_ctx{specs, spec_count};
    if (iterate_loaded_objects(resolve_libc_cb, &resolve_ctx) == 0) {
        return false;
    }
    PatchCtx patch_ctx{self_base, self_size, specs, spec_count};
    iterate_loaded_objects(patch_module_cb, &patch_ctx);
    return g_patched_count > 0;
}

void rollback_plt_hooks() {
    const size_t pg_sz = get_page_size();
    while (g_patched_count > 0) {
        const auto &entry = g_patched[--g_patched_count];
        const bool need_mprotect = (entry.orig_prot & PROT_WRITE) == 0;
        if (!need_mprotect ||
            syscall(SYS_mprotect, reinterpret_cast<void *>(entry.page), pg_sz,
                    PROT_READ | PROT_WRITE) == 0) {
            __atomic_store_n(entry.slot, entry.old_val, __ATOMIC_RELEASE);
            if (need_mprotect) {
                (void) syscall(SYS_mprotect, reinterpret_cast<void *>(entry.page), pg_sz,
                               entry.orig_prot);
            }
        }
    }
}

}  // namespace init_bridge
