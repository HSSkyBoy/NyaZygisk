/*
 * This file is part of Zygisk Next Next.
 *
 * Zygisk Next Next is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Zygisk Next Next is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Zygisk Next Next. If not, see <https://www.gnu.org/licenses/>.
 *
 * Copyright (C) 2026 VeryBaaad <verybaaad@outlook.com>
 */

#include "elf_util.h"

#include <android/log.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <unistd.h>

#include <array>
#include <cstring>
#include <unordered_set>

#include "obfuscated_string.hpp"

extern "C" {
#include "xz.h"
}

extern "C" void xz_crc32_init(void) {}

extern "C" uint32_t xz_crc32(const uint8_t *buf, size_t size, uint32_t crc) {
    crc = ~crc;
    for (size_t i = 0; i < size; ++i) {
        crc ^= buf[i];
        for (int bit = 0; bit < 8; ++bit) {
            uint32_t mask = 0U - (crc & 1U);
            crc = (crc >> 1U) ^ (0xedb88320U & mask);
        }
    }
    return ~crc;
}

#define ELF_LOGW(...) __android_log_print(ANDROID_LOG_WARN, "ZNNloader", __VA_ARGS__)

namespace znn {

// ---------------------------------------------------------------------------
// XZ helper for .gnu_debugdata
// ---------------------------------------------------------------------------

constexpr size_t kMaxGnuDebugDataSize = size_t{32} * 1024 * 1024;

static bool decompress_xz(const uint8_t *data, size_t size, std::vector<uint8_t> &out) {
    static constexpr uint8_t kXzMagic[] = {0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00};
    if (data == nullptr || size < sizeof(kXzMagic) || memcmp(data, kXzMagic, sizeof(kXzMagic)) != 0) {
        return false;
    }

    xz_dec *dec = xz_dec_init(XZ_DYNALLOC, kMaxGnuDebugDataSize);
    if (dec == nullptr) return false;

    out.clear();
    out.resize(size_t{64} * 1024);
    xz_buf b{};
    b.in = data;
    b.in_size = size;
    b.out = out.data();
    b.out_size = out.size();

    bool ok = false;
    for (;;) {
        xz_ret ret = xz_dec_run(dec, &b);
        if (ret == XZ_STREAM_END) {
            out.resize(b.out_pos);
            ok = true;
            break;
        }
        if (ret == XZ_UNSUPPORTED_CHECK) continue;
        if (ret != XZ_OK) break;
        if (b.out_pos == out.size()) {
            if (out.size() >= kMaxGnuDebugDataSize) break;
            const size_t next = std::min(out.size() * 2, kMaxGnuDebugDataSize);
            out.resize(next);
            b.out = out.data();
            b.out_size = out.size();
            continue;
        }
        if (b.in_pos == b.in_size) break;
    }

    xz_dec_end(dec);
    if (!ok) out.clear();
    return ok;
}

static bool isElf(const uint8_t* p, size_t size) {
    return size >= SELFMAG + 1 && p[EI_MAG0] == ELFMAG0 && p[EI_MAG1] == ELFMAG1 &&
           p[EI_MAG2] == ELFMAG2 && p[EI_MAG3] == ELFMAG3;
}


// ---------------------------------------------------------------------------
// ElfImage
// ---------------------------------------------------------------------------

// Resolve a library name (a bare soname like "libc.so" or an absolute path) to
// the path of the file mapped into this process, via /proc/self/maps.
std::string resolveMapPath(const char* name) {
    if (name == nullptr || name[0] == '\0') return {};
    const bool want_basename = (strchr(name, '/') == nullptr);

    std::array<char, 4096> io_buf{};
    ScopedWipe wipe_io(io_buf);
    FILE* f = fopen("/proc/self/maps", "re");
    if (!f) return {};
    setvbuf(f, io_buf.data(), _IOFBF, io_buf.size());

    std::array<char, 1024> line{};
    ScopedWipe wipe_line(line);
    std::array<char, 512> mpath{};
    ScopedWipe wipe_mpath(mpath);

    std::string resolved;
    while (fgets(line.data(), static_cast<int>(line.size()), f) != nullptr) {
        if (strchr(line.data(), '\n') == nullptr) {
            int ch = 0;
            while ((ch = fgetc(f)) != '\n' && ch != EOF) {
            }
        }
        uintptr_t start = 0, end = 0, offset = 0;
        unsigned int devmaj = 0, devmin = 0;
        uint64_t inode = 0;
        char perms[8] = {};
        mpath[0] = '\0';
        const int n = sscanf(line.data(),
                             "%" SCNxPTR "-%" SCNxPTR " %7s %" SCNxPTR " %x:%x %" SCNu64 " %511[^\n]",
                             &start, &end, perms, &offset, &devmaj, &devmin, &inode, mpath.data());
        if (n < 8 || mpath[0] == '\0' || mpath[0] == '[') continue;

        const char* basename = strrchr(mpath.data(), '/');
        basename = basename ? basename + 1 : mpath.data();

        const bool match =
            want_basename ? (strcmp(basename, name) == 0) : (strcmp(mpath.data(), name) == 0);
        if (match) {
            resolved = mpath.data();
            break;
        }
    }
    fclose(f);
    return resolved;
}

ElfImage::ElfImage(std::string path, uintptr_t base) : path_(std::move(path)), base_(base) {
    int fd = open(path_.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        // `path` may be a bare library name (e.g. "libc.so"); resolve it to the
        // actual mapped file path and try again.
        std::string resolved = resolveMapPath(path_.c_str());
        if (resolved.empty()) return;
        path_ = std::move(resolved);
        fd = open(path_.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) return;
    }

    struct stat st {};
    if (fstat(fd, &st) != 0 || st.st_size < static_cast<off_t>(sizeof(ElfW(Ehdr)))) {
        close(fd);
        return;
    }
    file_size_ = static_cast<size_t>(st.st_size);

    // IMPORTANT: resolve the load bias BEFORE mapping the file. The mmap
    // below adds a fresh whole-file map of `path` to /proc/self/maps; if that
    // map sorts below the real loaded image, findLibraryBase() would return
    // the resolver's own file view as the base and every symbol address would
    // be garbage (typically unmapped). The base must be derived from the
    // library as actually loaded in this process, so it has to be computed
    // before the resolver creates any mapping of its own.
    if (base_ == 0) base_ = findLibraryBase(path_.c_str(), file_size_);

    file_ = static_cast<uint8_t*>(mmap(nullptr, file_size_, PROT_READ, MAP_PRIVATE, fd, 0));
    close(fd);
    if (file_ == MAP_FAILED) {
        file_ = nullptr;
        return;
    }

    ehdr_ = reinterpret_cast<const ElfW(Ehdr)*>(file_);
    if (!isElf(file_, file_size_) || file_size_ < sizeof(ElfW(Ehdr)) ||
        ehdr_->e_shoff > file_size_ ||
        static_cast<size_t>(ehdr_->e_shnum) > (file_size_ - ehdr_->e_shoff) / sizeof(ElfW(Shdr))) {
        return;
    }

    if (base_ == 0 && ehdr_->e_type == ET_EXEC) base_ = 0;  // absolute addresses

    is_dyn_ = (ehdr_->e_type == ET_DYN);
    // A dynamic image must be loaded somewhere in this process; if we could not
    // find its base, resolution would produce garbage addresses.
    if (is_dyn_ && base_ == 0) return;

    // Verify the base really points at a mapped ELF header (guards against a
    // stale/wrong maps match).
    if (is_dyn_ && memcmp(reinterpret_cast<const void*>(base_), ELFMAG, SELFMAG) != 0) {
        ELF_LOGW("ElfImage %s: base %p does not look like an ELF header", path_.c_str(),
                 reinterpret_cast<void*>(base_));
        return;
    }

    // Section header string table.
    if (ehdr_->e_shstrndx != SHN_UNDEF && ehdr_->e_shstrndx < ehdr_->e_shnum) {
        const ElfW(Shdr)* shdrs = reinterpret_cast<const ElfW(Shdr)*>(file_ + ehdr_->e_shoff);
        const ElfW(Shdr)* shstr = &shdrs[ehdr_->e_shstrndx];
        if (shstr->sh_offset <= file_size_ && shstr->sh_size <= file_size_ - shstr->sh_offset)
            section_names_ = reinterpret_cast<const char*>(file_ + shstr->sh_offset);
    }

    valid_ = true;
}

ElfImage::~ElfImage() {
    if (file_) munmap(file_, file_size_);
}

void ElfImage::parseSymbols(const ElfW(Shdr)* str_sh, const char* strtab,
                            const ElfW(Sym)* symtab, size_t count, uintptr_t bias) const {
    if (!strtab || !symtab) return;
    for (size_t i = 0; i < count; ++i) {
        const ElfW(Sym)& s = symtab[i];
        if (s.st_shndx == SHN_UNDEF) continue;
        if (s.st_name == 0) continue;
        if (s.st_name >= str_sh->sh_size) continue;
        const char* name = strtab + s.st_name;
        size_t max_len = str_sh->sh_size - s.st_name;
        size_t len = strnlen(name, max_len);
        if (len == 0 || len == max_len) continue;

        SymbolInfo info;
        info.name.assign(name, len);
        info.addr = bias + s.st_value;
        info.size = s.st_size;
        symbols_.push_back(std::move(info));
    }
}

bool ElfImage::parseGnuDebugData(const uint8_t* data, size_t size) const {
    std::vector<uint8_t> out;
    if (!decompress_xz(data, size, out)) return false;
    if (!isElf(out.data(), out.size()) || out.size() < sizeof(ElfW(Ehdr))) return false;
    const auto* deh = reinterpret_cast<const ElfW(Ehdr)*>(out.data());
    if (deh->e_shoff > out.size() ||
        static_cast<size_t>(deh->e_shnum) > (out.size() - deh->e_shoff) / sizeof(ElfW(Shdr))) {
        return false;
    }

    debugdata_ = std::move(out);
    debugdata_ehdr_ = reinterpret_cast<const ElfW(Ehdr)*>(debugdata_.data());
    return true;
}


void ElfImage::ensureParsed() const {
    std::lock_guard<std::mutex> lk(parse_mutex_);
    if (parsed_) return;

    const uintptr_t bias = is_dyn_ ? base_ : 0;
    const ElfW(Shdr)* shdrs = reinterpret_cast<const ElfW(Shdr)*>(file_ + ehdr_->e_shoff);
    const size_t shnum = ehdr_->e_shnum;
    const size_t shstr_size =
        (ehdr_->e_shstrndx != SHN_UNDEF && ehdr_->e_shstrndx < shnum) ? shdrs[ehdr_->e_shstrndx].sh_size : 0;

    auto sec_name = [&](const ElfW(Shdr)& sh) -> const char* {
        if (!section_names_ || sh.sh_name >= shstr_size) return "";
        size_t max_len = shstr_size - sh.sh_name;
        const char* p = section_names_ + sh.sh_name;
        return strnlen(p, max_len) < max_len ? p : "";
    };

    // Iterate section headers directly.
    for (size_t i = 0; i < shnum; ++i) {
        const ElfW(Shdr)& sh = shdrs[i];

        if (sh.sh_type == SHT_SYMTAB || sh.sh_type == SHT_DYNSYM) {
            if (sh.sh_link >= shnum || sh.sh_entsize < sizeof(ElfW(Sym))) continue;
            if (sh.sh_offset > file_size_ || sh.sh_size > file_size_ - sh.sh_offset) continue;
            const ElfW(Shdr)& str_sh = shdrs[sh.sh_link];
            if (str_sh.sh_offset > file_size_ || str_sh.sh_size > file_size_ - str_sh.sh_offset) continue;
            const char* strtab = reinterpret_cast<const char*>(file_ + str_sh.sh_offset);
            const ElfW(Sym)* symtab = reinterpret_cast<const ElfW(Sym)*>(file_ + sh.sh_offset);
            size_t count = sh.sh_size / sh.sh_entsize;
            parseSymbols(&str_sh, strtab, symtab, count, bias);
        } else if (sh.sh_type == SHT_PROGBITS && strcmp(sec_name(sh), ".gnu_debugdata") == 0 &&
                   sh.sh_offset <= file_size_ && sh.sh_size <= file_size_ - sh.sh_offset) {
            parseGnuDebugData(file_ + sh.sh_offset, sh.sh_size);
        }
    }

    // Mini debug info symbol table (addresses keep the same bias as the main image).
    if (debugdata_ehdr_) {
        const ElfW(Ehdr)* deh = debugdata_ehdr_;
        const size_t dsize = debugdata_.size();
        const ElfW(Shdr)* dshdrs =
            reinterpret_cast<const ElfW(Shdr)*>(debugdata_.data() + deh->e_shoff);
        const size_t dshnum = deh->e_shnum;
        for (size_t i = 0; i < dshnum; ++i) {
            const ElfW(Shdr)& sh = dshdrs[i];
            if (sh.sh_type != SHT_SYMTAB) continue;
            if (sh.sh_link >= dshnum || sh.sh_entsize < sizeof(ElfW(Sym))) continue;
            if (sh.sh_offset > dsize || sh.sh_size > dsize - sh.sh_offset) continue;
            const ElfW(Shdr)& str_sh = dshdrs[sh.sh_link];
            if (str_sh.sh_offset > dsize || str_sh.sh_size > dsize - str_sh.sh_offset) continue;
            const char* strtab = reinterpret_cast<const char*>(debugdata_.data() + str_sh.sh_offset);
            const ElfW(Sym)* symtab = reinterpret_cast<const ElfW(Sym)*>(debugdata_.data() + sh.sh_offset);
            size_t count = sh.sh_size / sh.sh_entsize;
            parseSymbols(&str_sh, strtab, symtab, count, bias);
        }
    }

    // De-duplicate by symbol name (keeping first occurrence) so ICF-merged functions
    // and symbol aliases sharing the same address are preserved.
    std::unordered_set<std::string> seen;
    std::vector<SymbolInfo> unique;
    unique.reserve(symbols_.size());
    for (auto& s : symbols_) {
        if (seen.insert(s.name).second) unique.push_back(std::move(s));
    }
    symbols_ = std::move(unique);
    parsed_ = true;
}

const SymbolInfo* ElfImage::lookup(const char* name, bool prefix) const {
    if (!name) return nullptr;
    ensureParsed();
    if (prefix) {
        size_t n = strlen(name);
        for (const auto& s : symbols_) {
            if (s.name.compare(0, n, name) == 0) return &s;
        }
    } else {
        for (const auto& s : symbols_) {
            if (s.name == name) return &s;
        }
    }
    return nullptr;
}

void ElfImage::forEach(const std::function<bool(const char*, uintptr_t, size_t)>& cb) const {
    ensureParsed();
    for (const auto& s : symbols_) {
        if (!cb(s.name.c_str(), s.addr, s.size)) break;
    }
}

uintptr_t ElfImage::runtimeLookup(const char* name, size_t* size) const {
    if (!base_ || !name) return 0;

    // The ELF header must be mapped at the load bias.
    const ElfW(Ehdr)* eh = reinterpret_cast<const ElfW(Ehdr)*>(base_);
    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0) return 0;
#if defined(__LP64__)
    if (eh->e_ident[EI_CLASS] != ELFCLASS64) return 0;
#else
    if (eh->e_ident[EI_CLASS] != ELFCLASS32) return 0;
#endif
    if (eh->e_ident[EI_DATA] != ELFDATA2LSB) return 0;

    // Program headers -> PT_DYNAMIC -> dynsym/dynstr.
    const uint8_t* img = reinterpret_cast<const uint8_t*>(base_);
    const ElfW(Phdr)* ph = reinterpret_cast<const ElfW(Phdr)*>(img + eh->e_phoff);
    const ElfW(Dyn)* dyn = nullptr;
    for (int i = 0; i < eh->e_phnum; ++i) {
        if (ph[i].p_type == PT_DYNAMIC) {
            dyn = reinterpret_cast<const ElfW(Dyn)*>(img + ph[i].p_vaddr);
            break;
        }
    }
    if (!dyn) return 0;

    const ElfW(Sym)* symtab = nullptr;
    const char* strtab = nullptr;
    size_t strsz = 0;
    for (const ElfW(Dyn)* d = dyn; d->d_tag != DT_NULL; ++d) {
        switch (d->d_tag) {
            case DT_SYMTAB:
                symtab = reinterpret_cast<const ElfW(Sym)*>(img + d->d_un.d_ptr);
                break;
            case DT_STRTAB:
                strtab = reinterpret_cast<const char*>(img + d->d_un.d_ptr);
                break;
            case DT_STRSZ:
                strsz = static_cast<size_t>(d->d_un.d_val);
                break;
            default:
                break;
        }
    }
    if (!symtab || !strtab || strsz == 0) return 0;

    // Bound the scan to the mapping that holds the symtab, and further to the
    // strtab when it follows (the dynsym precedes the dynstr in every standard
    // layout). A fixed cap could walk past the mapping into unmapped memory.
    const uintptr_t symtab_address = reinterpret_cast<uintptr_t>(symtab);
    size_t max_syms = 0;
    {
        std::array<char, 4096> io_buf{};
        ScopedWipe wipe_io(io_buf);
        FILE* f = fopen("/proc/self/maps", "re");
        if (f != nullptr) {
            setvbuf(f, io_buf.data(), _IOFBF, io_buf.size());
            std::array<char, 1024> line{};
            ScopedWipe wipe_line(line);
            while (fgets(line.data(), static_cast<int>(line.size()), f) != nullptr) {
                if (strchr(line.data(), '\n') == nullptr) {
                    int ch = 0;
                    while ((ch = fgetc(f)) != '\n' && ch != EOF) {
                    }
                }
                uintptr_t start = 0, end = 0;
                if (sscanf(line.data(), "%" SCNxPTR "-%" SCNxPTR, &start, &end) != 2) continue;
                if (symtab_address >= start && symtab_address < end) {
                    max_syms = static_cast<size_t>(end - symtab_address) / sizeof(ElfW(Sym));
                    break;
                }
            }
            fclose(f);
        }
    }
    const uintptr_t strtab_address = reinterpret_cast<uintptr_t>(strtab);
    if (strtab_address > symtab_address) {
        const size_t distance =
            static_cast<size_t>(strtab_address - symtab_address) / sizeof(ElfW(Sym));
        if (distance < max_syms) max_syms = distance;
    }
    if (max_syms == 0) return 0;

    for (size_t i = 1; i < max_syms; ++i) {
        const ElfW(Sym)& s = symtab[i];
        if (s.st_shndx == SHN_UNDEF) continue;
        if (s.st_name == 0 || s.st_name >= strsz) continue;
        const char* sym_name = strtab + s.st_name;
        size_t max_len = strsz - s.st_name;
        if (strnlen(sym_name, max_len) == max_len) continue;
        if (strcmp(sym_name, name) == 0) {
            if (size) *size = s.st_size;
            return base_ + s.st_value;
        }
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Maps helpers
// ---------------------------------------------------------------------------

std::vector<MapEntry> parseMaps(const std::string& pid) {
    return parseMapsPath("/proc/" + pid + "/maps");
}

std::vector<MapEntry> parseMapsPath(const std::string& path) {
    std::vector<MapEntry> result;
    std::array<char, 4096> io_buf{};
    ScopedWipe wipe_io(io_buf);
    FILE* f = fopen(path.c_str(), "re");
    if (!f) return result;
    setvbuf(f, io_buf.data(), _IOFBF, io_buf.size());

    std::array<char, 1024> line{};
    ScopedWipe wipe_line(line);
    std::array<char, 512> mpath{};
    ScopedWipe wipe_mpath(mpath);

    while (fgets(line.data(), static_cast<int>(line.size()), f) != nullptr) {
        if (strchr(line.data(), '\n') == nullptr) {
            int ch = 0;
            while ((ch = fgetc(f)) != '\n' && ch != EOF) {
            }
        }
        uintptr_t start = 0, end = 0, offset = 0;
        unsigned int devmaj = 0, devmin = 0;
        uint64_t inode = 0;
        char perms[8] = {0};
        mpath[0] = '\0';
        // 7f000000-7f001000 r--p 00000000 fe:01 123 /path/to/lib.so
        int n = sscanf(line.data(),
                       "%" SCNxPTR "-%" SCNxPTR " %7s %" SCNxPTR " %x:%x %" SCNu64 " %511[^\n]",
                       &start, &end, perms, &offset, &devmaj, &devmin, &inode, mpath.data());
        if (n < 7) continue;

        MapEntry e;
        e.start = start;
        e.end = end;
        e.offset = offset;
        e.dev = static_cast<dev_t>(makedev(devmaj, devmin));
        e.inode = static_cast<ino_t>(inode);
        e.is_private = (perms[3] == 'p');
        if (perms[0] == 'r') e.perms |= PROT_READ;
        if (perms[1] == 'w') e.perms |= PROT_WRITE;
        if (perms[2] == 'x') e.perms |= PROT_EXEC;
        e.path = (n >= 8) ? mpath.data() : "";
        result.push_back(std::move(e));
    }
    fclose(f);
    return result;
}

uintptr_t findLibraryBaseInMaps(const std::vector<MapEntry>& maps, const char* name,
                                size_t whole_size) {
    bool want_basename = (strchr(name, '/') == nullptr);
    for (const auto& m : maps) {
        if (m.path.empty() || m.path[0] == '[') continue;

        const char* basename = strrchr(m.path.c_str(), '/');
        basename = basename ? basename + 1 : m.path.c_str();

        bool match = want_basename ? (strcmp(basename, name) == 0) : (m.path == name);
        if (!match) continue;

        // Skip a raw whole-file mapping of the same library (as created by
        // ElfImage's own mmap, or by another still-live resolver). It is a
        // plain data view of the file, not the image loaded by the linker,
        // and would otherwise be picked up as the load base when it sorts
        // below the real mapping.
        if (whole_size != 0) {
            const long raw_pg = sysconf(_SC_PAGESIZE);
            const uintptr_t pg = raw_pg > 0 ? static_cast<uintptr_t>(raw_pg) : 4096u;
            const uintptr_t span = m.end - m.start;
            if (span >= whole_size && span - whole_size < pg) continue;
        }

        // For an ET_DYN image every map entry's file offset is relative to the
        // load bias, so start - offset yields the bias from ANY segment — do
        // not rely on the offset-0 header map being present or listed first.
        if (m.start >= m.offset) return m.start - m.offset;
    }
    return 0;
}

uintptr_t findLibraryBase(const char* name, size_t whole_size) {
    if (name == nullptr || name[0] == '\0') return 0;
    const bool want_basename = (strchr(name, '/') == nullptr);
    const long raw_pg = sysconf(_SC_PAGESIZE);
    const uintptr_t pg = raw_pg > 0 ? static_cast<uintptr_t>(raw_pg) : 4096u;

    std::array<char, 4096> io_buf{};
    ScopedWipe wipe_io(io_buf);
    FILE* f = fopen("/proc/self/maps", "re");
    if (!f) return 0;
    setvbuf(f, io_buf.data(), _IOFBF, io_buf.size());

    std::array<char, 1024> line{};
    ScopedWipe wipe_line(line);
    std::array<char, 512> mpath{};
    ScopedWipe wipe_mpath(mpath);

    uintptr_t base = 0;
    while (fgets(line.data(), static_cast<int>(line.size()), f) != nullptr) {
        if (strchr(line.data(), '\n') == nullptr) {
            int ch = 0;
            while ((ch = fgetc(f)) != '\n' && ch != EOF) {
            }
        }
        uintptr_t start = 0, end = 0, offset = 0;
        unsigned int devmaj = 0, devmin = 0;
        uint64_t inode = 0;
        char perms[8] = {};
        mpath[0] = '\0';
        const int n = sscanf(line.data(),
                             "%" SCNxPTR "-%" SCNxPTR " %7s %" SCNxPTR " %x:%x %" SCNu64 " %511[^\n]",
                             &start, &end, perms, &offset, &devmaj, &devmin, &inode, mpath.data());
        if (n < 8 || mpath[0] == '\0' || mpath[0] == '[') continue;

        const char* basename = strrchr(mpath.data(), '/');
        basename = basename ? basename + 1 : mpath.data();

        const bool match =
            want_basename ? (strcmp(basename, name) == 0) : (strcmp(mpath.data(), name) == 0);
        if (!match) continue;

        if (whole_size != 0) {
            const uintptr_t span = end - start;
            if (span >= whole_size && span - whole_size < pg) continue;
        }
        if (start >= offset) {
            base = start - offset;
            break;
        }
    }
    fclose(f);
    return base;
}

uintptr_t resolveLibrarySymbol(const char* lib_name, const char* symbol, size_t* size) {
    ElfImage img(lib_name, 0);
    if (!img.valid()) return 0;
    const SymbolInfo* s = img.lookup(symbol, false);
    if (!s) return 0;
    if (size) *size = s->size;
    return s->addr;
}

}  // namespace znn
