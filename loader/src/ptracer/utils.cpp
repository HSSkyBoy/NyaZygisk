#ifndef _LARGEFILE64_SOURCE
#define _LARGEFILE64_SOURCE
#endif
#include "utils.hpp"

#include <dirent.h>
#include <dlfcn.h>
#include <elf.h>
#include <fcntl.h>
#include <libgen.h>
#include <limits.h>
#include <link.h>
#include <sched.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cinttypes>
#include <csignal>
#include <ctime>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ios>
#include <limits>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include "daemon.hpp"
#include "init_bridge_protocol.hpp"
#include "logging.hpp"
#include "obfuscated_string.hpp"

/**
 * @brief Scans and parses the /proc/[pid]/maps file for a given process.
 * @param pid The process ID to scan, as a string ("self" is also valid).
 * @return A vector of MapInfo structs, each representing a memory mapping.
 */
std::vector<MapInfo> MapInfo::Scan(const std::string &pid) {
    std::vector<MapInfo> info;
    std::string file_name = "/proc/" + pid + "/maps";
    auto maps = std::unique_ptr<FILE, decltype(&fclose)>{fopen(file_name.c_str(), "re"), &fclose};

    if (!maps) {
        PLOGE("fopen %s", file_name.c_str());
        return info;
    }

    char *line = nullptr;
    size_t len = 0;
    while (getline(&line, &len, maps.get()) > 0) {
        // Line format: start-end perms offset dev:minor inode pathname
        uintptr_t start, end, off;
        uint64_t inode_raw = 0;
        unsigned int dev_major, dev_minor;
        std::array<char, 5> perm{};  // rwxp\0
        int path_off = 0;

        if (sscanf(line, "%" SCNxPTR "-%" SCNxPTR " %4s %" SCNxPTR " %x:%x %" SCNu64 " %n", &start,
                   &end, perm.data(), &off, &dev_major, &dev_minor, &inode_raw, &path_off) != 7) {
            continue;
        }

        // Find the start of the pathname, skipping spaces.
        while (path_off > 0 && isspace(static_cast<unsigned char>(line[path_off]))) {
            path_off++;
        }

        // Trim trailing newline from path.
        if (auto nl = strchr(line + path_off, '\n'); nl != nullptr) {
            *nl = '\0';
        }

        auto &ref = info.emplace_back(MapInfo{start, end, 0, perm[3] == 'p', off,
                                              static_cast<dev_t>(makedev(dev_major, dev_minor)),
                                              inode_raw, line + path_off});
        if (perm[0] == 'r') ref.perms |= PROT_READ;
        if (perm[1] == 'w') ref.perms |= PROT_WRITE;
        if (perm[2] == 'x') ref.perms |= PROT_EXEC;
    }
    free(line);
    return info;
}

namespace {

std::atomic<bool> g_process_vm_unsupported{false};

ssize_t read_proc_mem(int pid, uintptr_t remote_addr, void *buf, size_t len) {
    if (len == 0) return 0;
    constexpr uintptr_t kMaxOff = static_cast<uintptr_t>(std::numeric_limits<off64_t>::max());
    if (remote_addr > kMaxOff || len > kMaxOff - remote_addr) {
        errno = EOVERFLOW;
        return -1;
    }

    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/mem", pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;

    auto *out = static_cast<uint8_t *>(buf);
    size_t total = 0;
    int saved_errno = 0;
    while (total < len) {
        const off64_t off = static_cast<off64_t>(remote_addr + total);
        ssize_t n = pread64(fd, out + total, len - total, off);
        if (n < 0) {
            if (errno == EINTR) continue;
            saved_errno = errno;
            break;
        }
        if (n == 0) {
            saved_errno = EIO;
            break;
        }
        total += static_cast<size_t>(n);
    }

    close(fd);
    if (total > 0) return static_cast<ssize_t>(total);
    errno = saved_errno != 0 ? saved_errno : EIO;
    return -1;
}

ssize_t write_proc_mem(int pid, uintptr_t remote_addr, const void *buf, size_t len) {
    if (len == 0) return 0;
    constexpr uintptr_t kMaxOff = static_cast<uintptr_t>(std::numeric_limits<off64_t>::max());
    if (remote_addr > kMaxOff || len > kMaxOff - remote_addr) {
        errno = EOVERFLOW;
        return -1;
    }

    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/mem", pid);
    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0) return -1;

    const auto *in = static_cast<const uint8_t *>(buf);
    size_t total = 0;
    int saved_errno = 0;
    while (total < len) {
        const off64_t off = static_cast<off64_t>(remote_addr + total);
        ssize_t n = pwrite64(fd, in + total, len - total, off);
        if (n < 0) {
            if (errno == EINTR) continue;
            saved_errno = errno;
            break;
        }
        if (n == 0) {
            saved_errno = EIO;
            break;
        }
        total += static_cast<size_t>(n);
    }

    close(fd);
    if (total > 0) return static_cast<ssize_t>(total);
    errno = saved_errno != 0 ? saved_errno : EIO;
    return -1;
}

ssize_t read_proc_ptrace(int pid, uintptr_t remote_addr, void *buf, size_t len) {
    if (len == 0) return 0;
    constexpr size_t kWordSize = sizeof(long);
    auto *out = static_cast<uint8_t *>(buf);
    size_t total = 0;
    int saved_errno = 0;

    while (total < len) {
        const uintptr_t cur = remote_addr + total;
        const size_t offset = static_cast<size_t>(cur & (kWordSize - 1));
        const uintptr_t aligned = cur & ~(static_cast<uintptr_t>(kWordSize - 1));

        errno = 0;
        const long word = ptrace(PTRACE_PEEKDATA, pid, reinterpret_cast<void *>(aligned), nullptr);
        if (word == -1 && errno != 0) {
            saved_errno = errno;
            break;
        }

        const size_t avail = kWordSize - offset;
        const size_t chunk = std::min(avail, len - total);
        uint8_t word_bytes[kWordSize];
        memcpy(word_bytes, &word, kWordSize);
        memcpy(out + total, word_bytes + offset, chunk);
        total += chunk;
    }

    if (total > 0) return static_cast<ssize_t>(total);
    errno = saved_errno != 0 ? saved_errno : EIO;
    return -1;
}

ssize_t write_proc_ptrace(int pid, uintptr_t remote_addr, const void *buf, size_t len) {
    if (len == 0) return 0;
    constexpr size_t kWordSize = sizeof(long);
    const auto *in = static_cast<const uint8_t *>(buf);
    size_t total = 0;
    int saved_errno = 0;

    while (total < len) {
        const uintptr_t cur = remote_addr + total;
        const size_t offset = static_cast<size_t>(cur & (kWordSize - 1));
        const uintptr_t aligned = cur & ~(static_cast<uintptr_t>(kWordSize - 1));
        const size_t avail = kWordSize - offset;
        const size_t chunk = std::min(avail, len - total);

        uint8_t word_bytes[kWordSize]{};
        if (offset != 0 || chunk < kWordSize) {
            errno = 0;
            const long existing =
                ptrace(PTRACE_PEEKDATA, pid, reinterpret_cast<void *>(aligned), nullptr);
            if (existing == -1 && errno != 0) {
                saved_errno = errno;
                break;
            }
            memcpy(word_bytes, &existing, kWordSize);
        }

        memcpy(word_bytes + offset, in + total, chunk);
        long word = 0;
        memcpy(&word, word_bytes, kWordSize);
        if (ptrace(PTRACE_POKEDATA, pid, reinterpret_cast<void *>(aligned),
                   reinterpret_cast<void *>(static_cast<uintptr_t>(word))) == -1) {
            saved_errno = errno;
            break;
        }
        total += chunk;
    }

    if (total > 0) return static_cast<ssize_t>(total);
    errno = saved_errno != 0 ? saved_errno : EIO;
    return -1;
}

inline uintptr_t untag_remote_addr(uintptr_t addr) {
#if defined(__aarch64__)
    if ((addr & (uintptr_t{1} << 55)) == 0) {
        addr &= (uintptr_t{1} << 56) - 1;
    }
#endif
    return addr;
}

}  // namespace

/**
 * @brief Writes data to another process's memory using process_vm_writev,
 * falling back to /proc/<pid>/mem and PTRACE_POKEDATA when process_vm_writev returns ENOSYS.
 * @return The number of bytes written, or -1 on error.
 */
ssize_t write_proc(int pid, uintptr_t remote_addr, const void *buf, size_t len) {
    if (len == 0) return 0;
    remote_addr = untag_remote_addr(remote_addr);

    ssize_t bytes_written = -1;
    if (!g_process_vm_unsupported.load(std::memory_order_relaxed)) {
        // The iovec struct's iov_base is a non-const void*, so we must cast away constness.
        // This is safe as process_vm_writev treats the local iovec as a source.
        struct iovec local{.iov_base = const_cast<void *>(buf), .iov_len = len};
        struct iovec remote{.iov_base = (void *) remote_addr, .iov_len = len};
        bytes_written = process_vm_writev(pid, &local, 1, &remote, 1, 0);
        if (bytes_written >= 0) {
            if (static_cast<size_t>(bytes_written) != len) {
                LOGW("not fully written to 0x%" PRIxPTR ": wrote %zd, expected %zu", remote_addr,
                     bytes_written, len);
            }
            return bytes_written;
        }
        if (errno != ENOSYS) {
            PLOGE("process_vm_writev to addr 0x%" PRIxPTR, remote_addr);
            return -1;
        }
        if (!g_process_vm_unsupported.exchange(true, std::memory_order_relaxed)) {
            LOGW("process_vm_writev unsupported (ENOSYS); falling back to /proc/<pid>/mem and ptrace");
        }
    }

    bytes_written = write_proc_mem(pid, remote_addr, buf, len);
    if (bytes_written == -1) {
        bytes_written = write_proc_ptrace(pid, remote_addr, buf, len);
    }
    if (bytes_written == -1) {
        PLOGE("write_proc fallback to addr 0x%" PRIxPTR, remote_addr);
    } else if (static_cast<size_t>(bytes_written) != len) {
        LOGW("not fully written to 0x%" PRIxPTR ": wrote %zd, expected %zu", remote_addr,
             bytes_written, len);
    }
    return bytes_written;
}

/**
 * @brief Reads data from another process's memory using process_vm_readv,
 * falling back to /proc/<pid>/mem and PTRACE_PEEKDATA when process_vm_readv returns ENOSYS.
 * @return The number of bytes read, or -1 on error.
 */
ssize_t read_proc(int pid, uintptr_t remote_addr, void *buf, size_t len) {
    if (len == 0) return 0;
    remote_addr = untag_remote_addr(remote_addr);

    ssize_t bytes_read = -1;
    if (!g_process_vm_unsupported.load(std::memory_order_relaxed)) {
        struct iovec local{.iov_base = buf, .iov_len = len};
        struct iovec remote{.iov_base = (void *) remote_addr, .iov_len = len};
        bytes_read = process_vm_readv(pid, &local, 1, &remote, 1, 0);
        if (bytes_read >= 0) {
            if (static_cast<size_t>(bytes_read) != len) {
                LOGW("not fully read from 0x%" PRIxPTR ": read %zd, expected %zu", remote_addr,
                     bytes_read, len);
            }
            return bytes_read;
        }
        if (errno != ENOSYS) {
            PLOGE("process_vm_readv from addr 0x%" PRIxPTR, remote_addr);
            return -1;
        }
        if (!g_process_vm_unsupported.exchange(true, std::memory_order_relaxed)) {
            LOGW("process_vm_readv unsupported (ENOSYS); falling back to /proc/<pid>/mem and ptrace");
        }
    }

    bytes_read = read_proc_mem(pid, remote_addr, buf, len);
    if (bytes_read == -1) {
        bytes_read = read_proc_ptrace(pid, remote_addr, buf, len);
    }
    if (bytes_read == -1) {
        PLOGE("read_proc fallback from addr 0x%" PRIxPTR, remote_addr);
    } else if (static_cast<size_t>(bytes_read) != len) {
        LOGW("not fully read from 0x%" PRIxPTR ": read %zd, expected %zu", remote_addr,
             bytes_read, len);
    }
    return bytes_read;
}

// --- Register Manipulation (Architecture Specific) ---

bool get_regs(int pid, struct user_regs_struct &regs) {
#if defined(__x86_64__) || defined(__i386__)
    if (ptrace(PTRACE_GETREGS, pid, 0, &regs) == -1) {
        PLOGE("ptrace(PTRACE_GETREGS)");
        return false;
    }
#elif defined(__aarch64__) || defined(__arm__) || defined(__riscv)
    struct iovec iov = {.iov_base = &regs, .iov_len = sizeof(regs)};
    if (ptrace(PTRACE_GETREGSET, pid, NT_PRSTATUS, &iov) == -1) {
        PLOGE("ptrace(PTRACE_GETREGSET)");
#if defined(__arm__)
        if (ptrace(PTRACE_GETREGS, pid, 0, &regs) == -1) {
            PLOGE("fallback to PTRACE_GETREGS");
            return false;
        }
#else
        return false;
#endif
    }
#endif
    return true;
}

bool set_regs(int pid, struct user_regs_struct &regs) {
#if defined(__x86_64__) || defined(__i386__)
    if (ptrace(PTRACE_SETREGS, pid, 0, &regs) == -1) {
        PLOGE("ptrace(PTRACE_SETREGS)");
        return false;
    }
#elif defined(__aarch64__) || defined(__arm__) || defined(__riscv)
    struct iovec iov = {.iov_base = &regs, .iov_len = sizeof(regs)};
    if (ptrace(PTRACE_SETREGSET, pid, NT_PRSTATUS, &iov) == -1) {
        PLOGE("ptrace(PTRACE_SETREGSET)");
#if defined(__arm__)
        if (ptrace(PTRACE_SETREGS, pid, 0, &regs) == -1) {
            PLOGE("fallback to PTRACE_SETREGS");
            return false;
        }
#else
        return false;
#endif
    }
#endif
    return true;
}

/**
 * @brief Finds the memory region containing an address and formats its details.
 * @param info A vector of memory maps for the process. Should be const.
 * @param addr The address to look for.
 * @return A formatted string like "/path/to/lib.so r-x", or "<unknown>".
 */
std::string get_addr_mem_region(const std::vector<MapInfo> &info, uintptr_t addr) {
    for (const auto &map : info) {
        if (map.start <= addr && map.end > addr) {
            std::string result = map.path;
            result += ' ';
            result += (map.perms & PROT_READ) ? 'r' : '-';
            result += (map.perms & PROT_WRITE) ? 'w' : '-';
            result += (map.perms & PROT_EXEC) ? 'x' : '-';
            return result;
        }
    }
    return "<unknown>";
}

namespace {

std::string_view strip_deleted_view(std::string_view path) {
    constexpr std::string_view kDeleted = " (deleted)";
    if (path.size() > kDeleted.size() && path.ends_with(kDeleted)) {
        path.remove_suffix(kDeleted.size());
    }
    return path;
}

bool matches_module_suffix(std::string_view raw_path, std::string_view suffix) {
    if (suffix.empty()) return false;
    const std::string_view path = strip_deleted_view(raw_path);
    if (path == suffix) return true;
    if (suffix.front() == '/') {
        return path.ends_with(suffix);
    }
    return path.size() > suffix.size() &&
           path[path.size() - suffix.size() - 1] == '/' &&
           path.ends_with(suffix);
}

const MapInfo *find_module_map(const std::vector<MapInfo> &info, std::string_view suffix) {
    for (const auto &map : info) {
        if (map.offset == 0 && matches_module_suffix(map.path, suffix)) {
            return &map;
        }
    }
    return nullptr;
}

const MapInfo *find_containing_map(const std::vector<MapInfo> &info, uintptr_t addr) {
#if defined(__arm__)
    addr &= ~uintptr_t{1};
#elif defined(__aarch64__)
    // Strip top byte / PAC tag bits above 48-bit userspace VA when matching VMA ranges.
    addr &= (uintptr_t{1} << 56) - 1;
#endif
    for (const auto &map : info) {
        if (map.start <= addr && addr < map.end) {
            return &map;
        }
    }
    return nullptr;
}

bool same_module_binary(const MapInfo &a, const MapInfo &b) {
    if (a.inode != 0 && b.inode != 0) {
        return a.dev == b.dev && a.inode == b.inode;
    }
    constexpr std::string_view kDeleted = " (deleted)";
    if (a.path.ends_with(kDeleted) || b.path.ends_with(kDeleted)) {
        return false;
    }
    return !a.path.empty() && a.path == b.path;
}

bool match_elf_symbol(const ElfW(Sym) &sym, const char *strtab, size_t strsz,
                      std::string_view func, uintptr_t map0_vaddr, uintptr_t &out_offset) {
    if (sym.st_shndx == SHN_UNDEF || sym.st_value == 0) return false;
    const unsigned char st_type = static_cast<unsigned char>(sym.st_info & 0xfU);
    // Reject STT_GNU_IFUNC (10): st_value is the resolver entrypoint, not the function itself.
    if (st_type == 10) return false;
    if (st_type != STT_FUNC && st_type != STT_NOTYPE) return false;
    if (sym.st_name >= strsz) return false;

    const char *name_ptr = strtab + sym.st_name;
    const size_t max_rem = strsz - sym.st_name;
    if (max_rem <= func.size()) return false;
    if (memcmp(name_ptr, func.data(), func.size()) != 0 || name_ptr[func.size()] != '\0') {
        return false;
    }
    out_offset = static_cast<uintptr_t>(sym.st_value) - map0_vaddr;
    return true;
}

const uint8_t *vaddr_to_file_ptr(const uint8_t *base, size_t file_size, const ElfW(Phdr) *phdrs,
                                 ElfW(Half) phnum, uintptr_t vaddr, size_t &avail_out) {
    for (ElfW(Half) i = 0; i < phnum; ++i) {
        const auto &ph = phdrs[i];
        if (ph.p_type != PT_LOAD) continue;
        if (vaddr >= ph.p_vaddr && (vaddr - ph.p_vaddr) < ph.p_filesz) {
            const uintptr_t delta = vaddr - ph.p_vaddr;
            const uintptr_t ph_off = static_cast<uintptr_t>(ph.p_offset);
            if (delta > UINTPTR_MAX - ph_off) continue;
            const uintptr_t file_off = ph_off + delta;
            if (file_off < file_size) {
                const size_t seg_rem = static_cast<size_t>(ph.p_filesz - delta);
                const size_t file_rem = file_size - static_cast<size_t>(file_off);
                avail_out = std::min(seg_rem, file_rem);
                return base + file_off;
            }
        }
    }
    avail_out = 0;
    return nullptr;
}

size_t compute_gnu_hash_sym_count(const uint32_t *hash, size_t avail_bytes) {
    if (!hash || avail_bytes < 16) return 0;
    const size_t buckets = hash[0];
    const size_t symndx = hash[1];
    const size_t bloom = hash[2];
    if (!buckets || !bloom || bloom > (avail_bytes - 16) / sizeof(ElfW(Addr))) return 0;
    const size_t after_bloom = 16 + bloom * sizeof(ElfW(Addr));
    if (buckets > (avail_bytes - after_bloom) / sizeof(uint32_t)) return 0;
    const size_t after_buckets = after_bloom + buckets * sizeof(uint32_t);
    const auto *bucket_arr =
        reinterpret_cast<const uint32_t *>(reinterpret_cast<const uint8_t *>(hash) + after_bloom);
    const auto *chain_arr =
        reinterpret_cast<const uint32_t *>(reinterpret_cast<const uint8_t *>(hash) + after_buckets);
    const size_t max_chains = (avail_bytes - after_buckets) / sizeof(uint32_t);

    size_t max_count = symndx;
    for (size_t i = 0; i < buckets; ++i) {
        const size_t first = bucket_arr[i];
        if (!first) continue;
        if (first < symndx || first - symndx >= max_chains) return 0;
        size_t idx = first - symndx;
        do {
            if (idx >= max_chains) return 0;
        } while ((chain_arr[idx++] & 1U) == 0);
        if (symndx + idx > max_count) max_count = symndx + idx;
    }
    return max_count;
}

bool resolve_symbol_in_elf_bytes(const uint8_t *base, size_t size, std::string_view func,
                                 uintptr_t &out_offset) {
    if (!base || size < sizeof(ElfW(Ehdr))) return false;
    const auto *ehdr = reinterpret_cast<const ElfW(Ehdr) *>(base);
    constexpr unsigned char kExpectedClass = (sizeof(void *) == 8) ? ELFCLASS64 : ELFCLASS32;
    if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0 ||
        ehdr->e_ident[EI_CLASS] != kExpectedClass ||
        ehdr->e_ident[EI_DATA] != ELFDATA2LSB ||
        ehdr->e_phentsize != sizeof(ElfW(Phdr)) || ehdr->e_phnum == 0 ||
        ehdr->e_phoff > size ||
        static_cast<size_t>(ehdr->e_phnum) * sizeof(ElfW(Phdr)) > size - ehdr->e_phoff) {
        return false;
    }

    const auto *phdrs = reinterpret_cast<const ElfW(Phdr) *>(base + ehdr->e_phoff);
    bool found_load = false;
    uintptr_t map0_vaddr = 0;
    const ElfW(Phdr) *dyn_phdr = nullptr;
    for (ElfW(Half) i = 0; i < ehdr->e_phnum; ++i) {
        if (phdrs[i].p_type == PT_LOAD) {
            if (phdrs[i].p_offset == 0) {
                map0_vaddr = static_cast<uintptr_t>(phdrs[i].p_vaddr);
                found_load = true;
            } else if (!found_load) {
                map0_vaddr = static_cast<uintptr_t>(phdrs[i].p_vaddr - phdrs[i].p_offset);
                found_load = true;
            }
        } else if (phdrs[i].p_type == PT_DYNAMIC) {
            dyn_phdr = &phdrs[i];
        }
    }
    if (!found_load) return false;

    // Pass 1: Section headers (SHT_DYNSYM preferred over SHT_SYMTAB).
    if (ehdr->e_shoff != 0 && ehdr->e_shnum > 0 && ehdr->e_shentsize == sizeof(ElfW(Shdr)) &&
        ehdr->e_shoff <= size &&
        static_cast<size_t>(ehdr->e_shnum) * sizeof(ElfW(Shdr)) <= size - ehdr->e_shoff) {
        const auto *shdrs = reinterpret_cast<const ElfW(Shdr) *>(base + ehdr->e_shoff);
        for (ElfW(Word) target_type : {static_cast<ElfW(Word)>(SHT_DYNSYM),
                                       static_cast<ElfW(Word)>(SHT_SYMTAB)}) {
            for (ElfW(Half) i = 0; i < ehdr->e_shnum; ++i) {
                if (shdrs[i].sh_type != target_type) continue;
                if (shdrs[i].sh_link >= ehdr->e_shnum ||
                    shdrs[i].sh_entsize != sizeof(ElfW(Sym))) {
                    continue;
                }
                const auto &strtab_sh = shdrs[shdrs[i].sh_link];
                if (shdrs[i].sh_offset > size || shdrs[i].sh_size > size - shdrs[i].sh_offset ||
                    strtab_sh.sh_offset > size ||
                    strtab_sh.sh_size > size - strtab_sh.sh_offset) {
                    continue;
                }
                const auto *symbols =
                    reinterpret_cast<const ElfW(Sym) *>(base + shdrs[i].sh_offset);
                const auto *strings = reinterpret_cast<const char *>(base + strtab_sh.sh_offset);
                const size_t count = shdrs[i].sh_size / sizeof(ElfW(Sym));
                for (size_t j = 1; j < count; ++j) {
                    if (match_elf_symbol(symbols[j], strings, strtab_sh.sh_size, func, map0_vaddr,
                                         out_offset)) {
                        return true;
                    }
                }
            }
        }
    }

    // Pass 2: PT_DYNAMIC symbol table (handles section-stripped system libraries).
    if (dyn_phdr && dyn_phdr->p_offset <= size &&
        dyn_phdr->p_filesz <= size - dyn_phdr->p_offset) {
        const auto *dyn = reinterpret_cast<const ElfW(Dyn) *>(base + dyn_phdr->p_offset);
        const size_t dyn_count = dyn_phdr->p_filesz / sizeof(ElfW(Dyn));
        uintptr_t symtab_vaddr = 0;
        uintptr_t strtab_vaddr = 0;
        uintptr_t hash_vaddr = 0;
        uintptr_t gnu_hash_vaddr = 0;
        size_t strsz = 0;
        size_t syment = sizeof(ElfW(Sym));

        for (size_t i = 0; i < dyn_count; ++i) {
            if (dyn[i].d_tag == DT_NULL) break;
            switch (dyn[i].d_tag) {
            case DT_SYMTAB:
                symtab_vaddr = static_cast<uintptr_t>(dyn[i].d_un.d_ptr);
                break;
            case DT_STRTAB:
                strtab_vaddr = static_cast<uintptr_t>(dyn[i].d_un.d_ptr);
                break;
            case DT_STRSZ:
                strsz = static_cast<size_t>(dyn[i].d_un.d_val);
                break;
            case DT_SYMENT:
                syment = static_cast<size_t>(dyn[i].d_un.d_val);
                break;
            case DT_HASH:
                hash_vaddr = static_cast<uintptr_t>(dyn[i].d_un.d_ptr);
                break;
            case DT_GNU_HASH:
                gnu_hash_vaddr = static_cast<uintptr_t>(dyn[i].d_un.d_ptr);
                break;
            default:
                break;
            }
        }
        if (symtab_vaddr && strtab_vaddr && syment == sizeof(ElfW(Sym))) {
            size_t sym_avail = 0;
            size_t str_avail = 0;
            const auto *sym_ptr =
                vaddr_to_file_ptr(base, size, phdrs, ehdr->e_phnum, symtab_vaddr, sym_avail);
            const auto *str_ptr =
                vaddr_to_file_ptr(base, size, phdrs, ehdr->e_phnum, strtab_vaddr, str_avail);
            if (sym_ptr && str_ptr) {
                const size_t eff_strsz = strsz ? std::min(strsz, str_avail) : str_avail;
                size_t sym_count = 0;
                if (hash_vaddr) {
                    size_t hash_avail = 0;
                    const auto *h = reinterpret_cast<const uint32_t *>(
                        vaddr_to_file_ptr(base, size, phdrs, ehdr->e_phnum, hash_vaddr, hash_avail));
                    if (h && hash_avail >= 8) sym_count = h[1];
                }
                if (!sym_count && gnu_hash_vaddr) {
                    size_t gh_avail = 0;
                    const auto *gh = reinterpret_cast<const uint32_t *>(vaddr_to_file_ptr(
                        base, size, phdrs, ehdr->e_phnum, gnu_hash_vaddr, gh_avail));
                    sym_count = compute_gnu_hash_sym_count(gh, gh_avail);
                }
                const size_t max_syms = sym_avail / sizeof(ElfW(Sym));
                if (sym_count > max_syms) sym_count = max_syms;
                const auto *symbols = reinterpret_cast<const ElfW(Sym) *>(sym_ptr);
                const auto *strings = reinterpret_cast<const char *>(str_ptr);
                for (size_t j = 1; j < sym_count; ++j) {
                    if (match_elf_symbol(symbols[j], strings, eff_strsz, func, map0_vaddr,
                                         out_offset)) {
                        return true;
                    }
                }
            }
        }
    }
    return false;
}

bool read_file_bytes(const std::string &path, uint64_t expected_inode, std::vector<uint8_t> &out) {
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    constexpr uint64_t kMaxElfFileSize = 64ULL * 1024ULL * 1024ULL;
    struct stat st{};
    if (fstat(fd, &st) != 0 || st.st_size <= 0 ||
        static_cast<uint64_t>(st.st_size) > kMaxElfFileSize) {
        close(fd);
        return false;
    }
    if (expected_inode != 0 && static_cast<uint64_t>(st.st_ino) != expected_inode) {
        close(fd);
        return false;
    }
    out.resize(static_cast<size_t>(st.st_size));
    size_t off = 0;
    while (off < out.size()) {
        const ssize_t n = read(fd, out.data() + off, out.size() - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            close(fd);
            return false;
        }
        off += static_cast<size_t>(n);
    }
    close(fd);
    return true;
}

bool resolve_symbol_in_remote_memory(int pid, const MapInfo &remote_mod, std::string_view func,
                                     uintptr_t &out_offset) {
    if (pid <= 0) return false;
    ElfW(Ehdr) ehdr{};
    if (read_proc(pid, remote_mod.start, &ehdr, sizeof(ehdr)) !=
        static_cast<ssize_t>(sizeof(ehdr))) {
        return false;
    }
    constexpr unsigned char kExpectedClass = (sizeof(void *) == 8) ? ELFCLASS64 : ELFCLASS32;
    if (memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 ||
        ehdr.e_ident[EI_CLASS] != kExpectedClass ||
        ehdr.e_ident[EI_DATA] != ELFDATA2LSB ||
        ehdr.e_phentsize != sizeof(ElfW(Phdr)) || ehdr.e_phnum == 0 || ehdr.e_phnum > 64) {
        return false;
    }
    std::vector<ElfW(Phdr)> phdrs(ehdr.e_phnum);
    const size_t ph_bytes = phdrs.size() * sizeof(ElfW(Phdr));
    if (read_proc(pid, remote_mod.start + ehdr.e_phoff, phdrs.data(), ph_bytes) !=
        static_cast<ssize_t>(ph_bytes)) {
        return false;
    }

    bool found_load = false;
    uintptr_t map0_vaddr = 0;
    const ElfW(Phdr) *dyn_ph = nullptr;
    for (const auto &ph : phdrs) {
        if (ph.p_type == PT_LOAD) {
            if (ph.p_offset == 0) {
                map0_vaddr = static_cast<uintptr_t>(ph.p_vaddr);
                found_load = true;
            } else if (!found_load) {
                map0_vaddr = static_cast<uintptr_t>(ph.p_vaddr - ph.p_offset);
                found_load = true;
            }
        } else if (ph.p_type == PT_DYNAMIC && ph.p_memsz >= sizeof(ElfW(Dyn)) &&
                   ph.p_memsz <= 65536) {
            dyn_ph = &ph;
        }
    }
    if (!found_load || !dyn_ph) return false;
    const uintptr_t runtime_bias = remote_mod.start - map0_vaddr;
    auto to_rt = [&](uintptr_t ptr) -> uintptr_t {
        for (const auto &ph : phdrs) {
            if (ph.p_type == PT_LOAD && ptr >= ph.p_vaddr && (ptr - ph.p_vaddr) < ph.p_memsz) {
                return runtime_bias + ptr;
            }
        }
        return ptr >= remote_mod.start ? ptr : (runtime_bias + ptr);
    };

    std::vector<ElfW(Dyn)> dyns(dyn_ph->p_memsz / sizeof(ElfW(Dyn)));
    const size_t dyn_bytes = dyns.size() * sizeof(ElfW(Dyn));
    if (read_proc(pid, runtime_bias + dyn_ph->p_vaddr, dyns.data(), dyn_bytes) !=
        static_cast<ssize_t>(dyn_bytes)) {
        return false;
    }

    uintptr_t symtab_rt = 0;
    uintptr_t strtab_rt = 0;
    uintptr_t hash_rt = 0;
    uintptr_t gnu_hash_rt = 0;
    size_t strsz = 0;
    size_t syment = sizeof(ElfW(Sym));
    for (const auto &d : dyns) {
        if (d.d_tag == DT_NULL) break;
        switch (d.d_tag) {
        case DT_SYMTAB:
            symtab_rt = to_rt(static_cast<uintptr_t>(d.d_un.d_ptr));
            break;
        case DT_STRTAB:
            strtab_rt = to_rt(static_cast<uintptr_t>(d.d_un.d_ptr));
            break;
        case DT_STRSZ:
            strsz = static_cast<size_t>(d.d_un.d_val);
            break;
        case DT_SYMENT:
            syment = static_cast<size_t>(d.d_un.d_val);
            break;
        case DT_HASH:
            hash_rt = to_rt(static_cast<uintptr_t>(d.d_un.d_ptr));
            break;
        case DT_GNU_HASH:
            gnu_hash_rt = to_rt(static_cast<uintptr_t>(d.d_un.d_ptr));
            break;
        default:
            break;
        }
    }
    if (!symtab_rt || !strtab_rt || !strsz || strsz > (4U << 20) || syment != sizeof(ElfW(Sym))) {
        return false;
    }

    size_t sym_count = 0;
    if (hash_rt) {
        uint32_t hdr[2] = {};
        if (read_proc(pid, hash_rt, hdr, sizeof(hdr)) == static_cast<ssize_t>(sizeof(hdr))) {
            sym_count = hdr[1];
        }
    }
    if (!sym_count && gnu_hash_rt) {
        for (const auto &ph : phdrs) {
            if (ph.p_type != PT_LOAD) continue;
            const uintptr_t seg_start = runtime_bias + ph.p_vaddr;
            const uintptr_t seg_end = seg_start + ph.p_filesz;
            if (gnu_hash_rt >= seg_start && gnu_hash_rt < seg_end) {
                const size_t gh_len =
                    std::min<size_t>(static_cast<size_t>(seg_end - gnu_hash_rt), 256U * 1024U);
                std::vector<uint8_t> gh_buf(gh_len);
                if (read_proc(pid, gnu_hash_rt, gh_buf.data(), gh_len) ==
                    static_cast<ssize_t>(gh_len)) {
                    sym_count = compute_gnu_hash_sym_count(
                        reinterpret_cast<const uint32_t *>(gh_buf.data()), gh_len);
                }
                break;
            }
        }
    }
    if (!sym_count || sym_count > 131072) return false;

    std::vector<char> strtab(strsz);
    if (read_proc(pid, strtab_rt, strtab.data(), strsz) != static_cast<ssize_t>(strsz)) {
        return false;
    }
    std::vector<ElfW(Sym)> syms(sym_count);
    const size_t sym_bytes = syms.size() * sizeof(ElfW(Sym));
    if (read_proc(pid, symtab_rt, syms.data(), sym_bytes) != static_cast<ssize_t>(sym_bytes)) {
        return false;
    }
    for (size_t j = 1; j < sym_count; ++j) {
        if (match_elf_symbol(syms[j], strtab.data(), strsz, func, map0_vaddr, out_offset)) {
            return true;
        }
    }
    return false;
}

void *resolve_remote_module_symbol(int pid, const MapInfo &remote_mod, std::string_view func) {
    uintptr_t offset = 0;
    const std::string clean_path(strip_deleted_view(remote_mod.path));
    if (!clean_path.empty() && clean_path.front() == '/') {
        std::vector<uint8_t> elf_bytes;
        bool loaded = false;
        if (pid > 0) {
            const std::string proc_root_path =
                "/proc/" + std::to_string(pid) + "/root" + clean_path;
            loaded = read_file_bytes(proc_root_path, remote_mod.inode, elf_bytes);
        }
        if (!loaded) {
            loaded = read_file_bytes(clean_path, remote_mod.inode, elf_bytes);
        }
        if (loaded && resolve_symbol_in_elf_bytes(elf_bytes.data(), elf_bytes.size(), func, offset)) {
            uintptr_t remote_addr = remote_mod.start + offset;
            LOGV("resolved remote %s!%.*s from ELF at 0x%" PRIxPTR " (base 0x%" PRIxPTR
                 ", offset 0x%" PRIxPTR ")",
                 clean_path.c_str(), static_cast<int>(func.size()), func.data(), remote_addr,
                 remote_mod.start, offset);
            return reinterpret_cast<void *>(remote_addr);
        }
    }
    if (resolve_symbol_in_remote_memory(pid, remote_mod, func, offset)) {
        uintptr_t remote_addr = remote_mod.start + offset;
        LOGV("resolved remote %s!%.*s from process memory at 0x%" PRIxPTR,
             remote_mod.path.c_str(), static_cast<int>(func.size()), func.data(), remote_addr);
        return reinterpret_cast<void *>(remote_addr);
    }
    return nullptr;
}

}  // namespace

/**
 * @brief Finds a suitable address within a module to use as a return address for remote calls.
 *        This heuristic looks for the first non-executable segment of the library.
 *        Using such an address ensures that when our remote call "returns", it traps
 *        with a SIGSEGV instead of executing unknown code, allowing us to regain control.
 */
void *find_module_return_addr(const std::vector<MapInfo> &info, std::string_view suffix) {
    for (const auto &map : info) {
        if ((map.perms & PROT_EXEC) == 0 && matches_module_suffix(map.path, suffix)) {
            return reinterpret_cast<void *>(map.start);
        }
    }
    return nullptr;
}

/**
 * @brief Finds the base address of a loaded module (the first mapping with zero offset).
 */
void *find_module_base(const std::vector<MapInfo> &info, std::string_view suffix) {
    if (const auto *map = find_module_map(info, suffix)) {
        return reinterpret_cast<void *>(map->start);
    }
    return nullptr;
}

/**
 * @brief Calculates the address of a function in a remote process.
 *
 * Uses local `dlsym` offset arithmetic ONLY when the local and remote processes map the
 * exact same underlying ELF binary (e.g. both map `/apex/com.android.runtime/.../libdl.so`).
 * When they differ (e.g. PID 1 maps `/system/lib64/bootstrap/libdl.so` while the tracer
 * maps `/apex/com.android.runtime/lib64/bionic/libdl.so`), resolves the symbol directly
 * from the remote module's own ELF symbol table.
 */
static void *find_func_addr_from_loaded_module(const std::vector<MapInfo> &local_info,
                                               const MapInfo &remote_mod,
                                               std::string_view module, std::string_view func) {
    const auto *local_mod = find_module_map(local_info, module);
    if (!local_mod || !same_module_binary(*local_mod, remote_mod)) {
        return nullptr;
    }

    const std::string mod_name(module);
    const std::string fn_name(func);
    auto lib = dlopen(mod_name.c_str(), RTLD_NOW);
    if (lib == nullptr) {
        return nullptr;
    }

    auto local_sym = reinterpret_cast<uintptr_t>(dlsym(lib, fn_name.c_str()));
    dlclose(lib);
    if (local_sym == 0) {
        return nullptr;
    }

    const auto *sym_owner = find_containing_map(local_info, local_sym);
    if (!sym_owner || !same_module_binary(*sym_owner, remote_mod)) {
        return nullptr;
    }

    uintptr_t remote_addr = remote_mod.start + (local_sym - local_mod->start);
    LOGV("found remote %s!%s at 0x%" PRIxPTR " (local base 0x%" PRIxPTR ", remote base 0x%" PRIxPTR
         ")",
         mod_name.c_str(), fn_name.c_str(), remote_addr, local_mod->start, remote_mod.start);
    return reinterpret_cast<void *>(remote_addr);
}

void *find_linker_func_addr(int pid, const std::vector<MapInfo> &remote_info,
                            std::string_view func) {
#if defined(__LP64__)
    constexpr std::string_view kLinkerName = "linker64";
#else
    constexpr std::string_view kLinkerName = "linker";
#endif
    if (const auto *remote_linker = find_module_map(remote_info, kLinkerName)) {
        return resolve_remote_module_symbol(pid, *remote_linker, func);
    }
    return nullptr;
}

void *find_func_addr(int pid, const std::vector<MapInfo> &local_info,
                     const std::vector<MapInfo> &remote_info, std::string_view module,
                     std::string_view func) {
    if (const auto *remote_mod = find_module_map(remote_info, module)) {
        if (auto *addr = find_func_addr_from_loaded_module(local_info, *remote_mod, module, func)) {
            return addr;
        }
        if (auto *addr = resolve_remote_module_symbol(pid, *remote_mod, func)) {
            return addr;
        }
    }

    if (module == "libdl.so") {
        const char *linker_symbol = nullptr;
        if (func == "dlopen") {
            linker_symbol = "__dl_dlopen";
        } else if (func == "dlsym") {
            linker_symbol = "__dl_dlsym";
        } else if (func == "dlerror") {
            linker_symbol = "__dl_dlerror";
        } else if (func == "dlclose") {
            linker_symbol = "__dl_dlclose";
        } else if (func == "android_dlopen_ext") {
            linker_symbol = "__dl_android_dlopen_ext";
        }
        if (linker_symbol != nullptr) {
            if (auto *addr = find_linker_func_addr(pid, remote_info, linker_symbol)) {
                LOGV("falling back to remote linker symbol %s for libdl.so!%.*s", linker_symbol,
                     static_cast<int>(func.size()), func.data());
                return addr;
            }
        }
    }

    LOGE("failed to resolve remote symbol %.*s!%.*s", static_cast<int>(module.size()),
         module.data(), static_cast<int>(func.size()), func.data());
    return nullptr;
}

std::string read_remote_cstring(int pid, uintptr_t remote_addr, size_t max_len) {
    std::string out;
    if (pid <= 0 || remote_addr == 0 || max_len == 0) return out;
    out.reserve(std::min<size_t>(max_len, 128));
    uintptr_t cur = remote_addr;
    char buf[256];
    while (out.size() < max_len) {
        const size_t page_rem = 4096U - static_cast<size_t>(cur & 0xfffU);
        const size_t to_read =
            std::min({sizeof(buf), max_len - out.size(), page_rem});
        const ssize_t n = read_proc(pid, cur, buf, to_read);
        if (n <= 0) break;
        const auto *nul = static_cast<const char *>(memchr(buf, '\0', static_cast<size_t>(n)));
        if (nul != nullptr) {
            out.append(buf, static_cast<size_t>(nul - buf));
            break;
        }
        out.append(buf, static_cast<size_t>(n));
        cur += static_cast<size_t>(n);
    }
    return out;
}

// --- Remote Call Implementation ---

// Most ABIs require the stack to be 16-byte aligned.
constexpr uintptr_t STACK_ALIGN_MASK = ~uintptr_t{0xf};

void align_stack(struct user_regs_struct &regs, long preserve) {
    regs.REG_SP = (regs.REG_SP - preserve) & STACK_ALIGN_MASK;
}

uintptr_t push_bytes(int pid, struct user_regs_struct &regs, const void *data, size_t len) {
    if (!data || len == 0) return 0;
    regs.REG_SP -= len;
    align_stack(regs);  // Re-align after subtracting length.

    uintptr_t remote_addr = regs.REG_SP;
    if (write_proc(pid, remote_addr, data, len) != static_cast<ssize_t>(len)) {
        LOGE("failed to write %zu bytes to remote process", len);
        return 0;  // Return 0 on failure.
    }
    return remote_addr;
}

/**
 * @brief Pushes a string onto the remote process's stack.
 * @return The address of the string in the remote process, or 0 on failure.
 */
uintptr_t push_string(int pid, struct user_regs_struct &regs, const char *str) {
    uintptr_t remote_addr = push_bytes(pid, regs, str, strlen(str) + 1);
    if (remote_addr != 0) {
        LOGV("pushed string \"%s\" to 0x%" PRIxPTR, str, remote_addr);
    }
    return remote_addr;
}

/**
 * @brief Executes a function in the remote process.
 *
 * This function is highly architecture-specific. It works by:
 * 1.  Setting up the remote process's registers according to the platform's C calling convention
 * (ABI).
 * 2.  Pushing arguments onto the remote stack if necessary.
 * 3.  Setting the return address register/stack to a specific `return_addr` (usually a
 * non-executable address).
 * 4.  Setting the instruction pointer to the `func_addr`.
 * 5.  Continuing the process, which executes the function.
 * 6.  Waiting for the process to trap (usually via SIGSEGV at our fake return address).
 * 7.  Reading the function's return value from the appropriate register.
 *
 * @return The return value of the remote function, or 0 on failure. A function returning
 * zero is indistinguishable from a failure by value alone, so a caller that needs to tell
 * them apart passes `ok`.
 */
uintptr_t remote_call(int pid, struct user_regs_struct &regs, uintptr_t func_addr,
                      uintptr_t return_addr, std::vector<long> &args, bool *ok,
                      std::chrono::milliseconds timeout, bool honor_abort) {
    if (ok) *ok = false;
    align_stack(regs);
    LOGV("calling remote function 0x%" PRIxPTR " with %zu args, return to 0x%" PRIxPTR, func_addr,
         args.size(), return_addr);

#if defined(__x86_64__)
    // ABI: rdi, rsi, rdx, rcx, r8, r9, then stack (16-byte aligned before `call` pushes ret addr)
    if (args.size() > 0) regs.rdi = args[0];
    if (args.size() > 1) regs.rsi = args[1];
    if (args.size() > 2) regs.rdx = args[2];
    if (args.size() > 3) regs.rcx = args[3];
    if (args.size() > 4) regs.r8 = args[4];
    if (args.size() > 5) regs.r9 = args[5];
    if (args.size() > 6) {
        size_t stack_args_size = (args.size() - 6) * sizeof(long);
        size_t padded_size = (stack_args_size + 15) & ~size_t{15};
        regs.REG_SP -= padded_size;
        if (write_proc(pid, regs.REG_SP, args.data() + 6, stack_args_size) !=
            (ssize_t) stack_args_size) {
            LOGE("failed to push stack arguments for x86_64 call");
            return 0;
        }
    }
    // Push return address
    regs.REG_SP -= sizeof(long);
    if (write_proc(pid, regs.REG_SP, &return_addr, sizeof(return_addr)) != sizeof(return_addr)) {
        LOGE("failed to push return address for x86_64 call");
        return 0;
    }
    regs.eflags &= ~static_cast<decltype(regs.eflags)>(1ULL << 10);  // Clear DF per System V ABI
    regs.REG_IP = func_addr;

#elif defined(__i386__)
    // ABI: All arguments on stack, 16-byte aligned before `call` pushes ret addr.
    if (!args.empty()) {
        size_t stack_args_size = args.size() * sizeof(long);
        size_t padded_size = (stack_args_size + 15) & ~size_t{15};
        regs.REG_SP -= padded_size;
        if (write_proc(pid, regs.REG_SP, args.data(), stack_args_size) !=
            (ssize_t) stack_args_size) {
            LOGE("failed to push arguments for i386 call");
            return 0;
        }
    }
    // Push return address
    regs.REG_SP -= sizeof(long);
    if (write_proc(pid, regs.REG_SP, &return_addr, sizeof(return_addr)) != sizeof(return_addr)) {
        LOGE("failed to write return addr for i386 call");
        return 0;
    }
    regs.eflags &= ~static_cast<decltype(regs.eflags)>(1ULL << 10);  // Clear DF per System V ABI
    regs.REG_IP = func_addr;

#elif defined(__aarch64__)
    // ABI: x0-x7, then 16-byte aligned stack
    for (size_t i = 0; i < args.size() && i < 8; i++) {
        regs.regs[i] = args[i];
    }
    if (args.size() > 8) {
        size_t stack_args_size = (args.size() - 8) * sizeof(long);
        size_t padded_size = (stack_args_size + 15) & ~size_t{15};
        regs.REG_SP -= padded_size;
        if (write_proc(pid, regs.REG_SP, args.data() + 8, stack_args_size) !=
            (ssize_t) stack_args_size) {
            LOGE("failed to push stack arguments for aarch64 call");
            return 0;
        }
    }
    regs.pstate &= ~(3ULL << 10);
    regs.regs[30] = return_addr;  // Link Register (LR)
    regs.REG_IP = func_addr;

#elif defined(__riscv) && __riscv_xlen == 64
    // ABI: a0-a7, then 16-byte aligned stack
    unsigned long *arg_regs[] = {&regs.a0, &regs.a1, &regs.a2, &regs.a3,
                                 &regs.a4, &regs.a5, &regs.a6, &regs.a7};
    for (size_t i = 0; i < args.size() && i < 8; i++) {
        *arg_regs[i] = args[i];
    }
    if (args.size() > 8) {
        size_t stack_args_size = (args.size() - 8) * sizeof(long);
        size_t padded_size = (stack_args_size + 15) & ~size_t{15};
        regs.REG_SP -= padded_size;
        if (write_proc(pid, regs.REG_SP, args.data() + 8, stack_args_size) !=
            (ssize_t) stack_args_size) {
            LOGE("failed to push stack arguments for riscv64 call");
            return 0;
        }
    }
    regs.ra = return_addr;  // Return Address (RA)
    regs.REG_IP = func_addr;

#elif defined(__arm__)
    // ABI: r0-r3, then 16-byte aligned stack
    for (size_t i = 0; i < args.size() && i < 4; i++) {
        regs.uregs[i] = args[i];
    }
    if (args.size() > 4) {
        size_t stack_args_size = (args.size() - 4) * sizeof(long);
        size_t padded_size = (stack_args_size + 15) & ~size_t{15};
        regs.REG_SP -= padded_size;
        if (write_proc(pid, (uintptr_t) regs.REG_SP, args.data() + 4, stack_args_size) !=
            (ssize_t) stack_args_size) {
            LOGE("failed to push stack arguments for arm call");
            return 0;
        }
    }
    regs.uregs[14] = return_addr;  // Link Register (LR)
    regs.REG_IP = func_addr;       // Program Counter (PC)

    // Handle Thumb vs ARM mode. The lowest bit of an address indicates Thumb mode.
    // The PC register itself must not have this bit set. It's stored in the CPSR.
    constexpr auto CPSR_T_MASK = 1lu << 5;
    // Clear CPSR.IT[7:0] (bits [26:25] and [15:10]) so a tracee stopped mid-Thumb-2
    // IT block does not execute the first instructions of func_addr conditionally.
    constexpr unsigned long kCpsrItMask = 0x0600fc00lu;
    regs.uregs[16] &= ~kCpsrItMask;
    if ((regs.REG_IP & 1) != 0) {
        // Thumb mode: remove LSB from PC and set T-bit in CPSR
        regs.REG_IP &= ~1;
        regs.uregs[16] |= CPSR_T_MASK;
    } else {
        // ARM mode: clear T-bit in CPSR
        regs.uregs[16] &= ~CPSR_T_MASK;
    }

#else
#error "Unsupported architecture for remote_call"
#endif

    if (!set_regs(pid, regs)) {
        LOGE("remote_call: failed to set registers before call");
        return 0;
    }

    auto is_at_return = [return_addr](const struct user_regs_struct &r) -> bool {
#if defined(__arm__)
        return (static_cast<uintptr_t>(r.REG_IP) & ~uintptr_t{1}) ==
               (return_addr & ~uintptr_t{1});
#else
        return static_cast<uintptr_t>(r.REG_IP) == return_addr;
#endif
    };
    auto is_return_trap = [](int st) -> bool {
        if (!WIFSTOPPED(st) || (st >> 16) != 0) return false;
        const int sig = WSTOPSIG(st);
        return sig == SIGSEGV || sig == SIGBUS || sig == SIGILL;
    };

    const bool has_timeout = timeout.count() > 0;
    const auto deadline = has_timeout ? (std::chrono::steady_clock::now() + timeout)
                                      : std::chrono::steady_clock::time_point{};

    int forward_sig = 0;
    bool first_iter = true;
    int status = 0;
    for (;;) {
        std::chrono::milliseconds rem_timeout{0};
        if (has_timeout) {
            if (first_iter) {
                rem_timeout = timeout;
            } else {
                const auto now = std::chrono::steady_clock::now();
                if (now >= deadline) {
                    LOGW("remote_call(%d): deadline expired while handling signals", pid);
                    return 0;
                }
                const auto rem_ms =
                    std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
                rem_timeout = std::chrono::milliseconds{rem_ms > 0 ? rem_ms : 1};
            }
        }
        first_iter = false;

        if (ptrace(PTRACE_CONT, pid, 0, forward_sig) == -1) {
            PLOGE("remote_call: ptrace(PTRACE_CONT) failed");
            return 0;
        }
        forward_sig = 0;

        if (!wait_for_trace(pid, &status, __WALL, rem_timeout, honor_abort)) {
            if (has_timeout || honor_abort) {
                // Re-stop the tracee cleanly after a timeout/abort so the caller can restore
                // backup registers and detach without leaving the tracee executing our frame.
                bool restopped = false;
                int stop_status = 0;
                if (ptrace(PTRACE_INTERRUPT, pid, 0, 0) == 0) {
                    restopped = wait_for_trace(pid, &stop_status, __WALL,
                                               std::chrono::milliseconds{250}, false);
                } else if ((errno == EIO || errno == EINVAL) && kill(pid, SIGSTOP) == 0) {
                    restopped = wait_for_trace(pid, &stop_status, __WALL,
                                               std::chrono::milliseconds{250}, false);
                }
                if (restopped && is_return_trap(stop_status) && get_regs(pid, regs) &&
                    is_at_return(regs)) {
                    LOGV("remote call returned during re-stop window, result: 0x%" PRIXPTR,
                         (uintptr_t) regs.REG_RET);
                    if (ok) *ok = true;
                    return regs.REG_RET;
                }
            }
            return 0;
        }

        const int event = status >> 16;
        const int sig = WSTOPSIG(status);
        if (event == PTRACE_EVENT_STOP || sig == SIGSTOP) {
            LOGV("remote_call(%d): ignoring stop %s", pid, parse_status(status).c_str());
            continue;
        }
        if (event != 0) {
            LOGV("remote_call(%d): ignoring ptrace event %s", pid, parse_status(status).c_str());
            continue;
        }
        if (sig == SIGSEGV || sig == SIGBUS || sig == SIGILL) {
            if (!get_regs(pid, regs)) {
                LOGE("remote_call: failed to get registers after call");
                return 0;
            }
            if (is_at_return(regs)) {
                LOGV("remote call returned, result: 0x%" PRIXPTR, (uintptr_t) regs.REG_RET);
                if (ok) *ok = true;
                return regs.REG_RET;
            }
            LOGE("process stopped unexpectedly after remote call: %s at ip=0x%" PRIXPTR
                 ", expected stop at 0x%" PRIXPTR,
                 parse_status(status).c_str(), (uintptr_t) regs.REG_IP, return_addr);
            return 0;
        }
        if (sig == SIGFPE || sig == SIGABRT || sig == SIGTRAP || sig == SIGSYS) {
            (void) get_regs(pid, regs);
            LOGE("process stopped by fatal signal during remote call: %s at ip=0x%" PRIXPTR
                 ", expected stop at 0x%" PRIXPTR,
                 parse_status(status).c_str(), (uintptr_t) regs.REG_IP, return_addr);
            return 0;
        }
        LOGV("remote_call(%d): forwarding async signal %s(%d) during call", pid, sigabbrev_np(sig),
             sig);
        forward_sig = sig;
    }
}

// --- Process Management ---

/**
 * @brief Skips the currently trapped syscall for a tracee.
 */
static bool tracee_skip_syscall(int pid) {
    user_regs_struct regs{};
    if (!get_regs(pid, regs)) {
        LOGE("tracee_skip_syscall: failed to get registers");
        return false;
    }

    // Set the syscall number to an invalid value (-1).
    // The kernel will see this and skip the syscall execution.
    regs.REG_SYSNR = -1;

    if (!set_regs(pid, regs)) {
        LOGE("tracee_skip_syscall: failed to set registers to skip syscall");
        return false;
    }

    // For ARM architectures, kernel syscall skipping requires the architecture-specific
    // ptrace request (updating REG_SYSNR via PTRACE_SETREGSET alone does not cancel an
    // in-flight syscall on ARM/AArch64). Fail cleanly if the request is unsupported or
    // denied instead of silently letting the trapped syscall execute.
#if defined(__aarch64__)
    int sysnr = -1;
    struct iovec iov = {.iov_base = &sysnr, .iov_len = sizeof(sysnr)};
    if (ptrace(PTRACE_SETREGSET, pid, reinterpret_cast<void *>(NT_ARM_SYSTEM_CALL), &iov) == -1) {
        PLOGE("tracee_skip_syscall: ptrace(PTRACE_SETREGSET, NT_ARM_SYSTEM_CALL) on pid %d", pid);
        return false;
    }
#elif defined(__arm__)
    if (ptrace(PTRACE_SET_SYSCALL, pid, nullptr,
               reinterpret_cast<void *>(static_cast<intptr_t>(-1))) == -1) {
        PLOGE("tracee_skip_syscall: ptrace(PTRACE_SET_SYSCALL) on pid %d", pid);
        return false;
    }
#endif
    return true;
}

/**
 * @brief Waits for a ptrace event, handling seccomp events specifically.
 *
 * Returns false instead of calling exit(1) so callers can restore tracee state,
 * detach cleanly, and avoid leaving Zygote frozen in SIGSTOP on error.
 */
bool wait_for_trace(int pid, int *status, int flags, std::chrono::milliseconds timeout,
                    bool honor_abort) {
    const bool has_timeout = timeout.count() > 0;
    const bool bounded = has_timeout || honor_abort;
    const auto deadline =
        has_timeout ? (std::chrono::steady_clock::now() + timeout) : std::chrono::steady_clock::time_point{};
    long sleep_ms = 1;

    while (true) {
        if (honor_abort && is_ptrace_abort_requested()) {
            LOGW("wait_for_trace(%d): abort requested", pid);
            return false;
        }

        const pid_t w = waitpid(pid, status, bounded ? (flags | WNOHANG) : flags);
        if (w == -1) {
            if (errno == EINTR) {
                continue;  // Interrupted by a signal, just retry.
            }
            PLOGE("waitpid(%d)", pid);
            return false;
        }
        if (w == 0) {
            long wait_ms = sleep_ms;
            if (has_timeout) {
                const auto now = std::chrono::steady_clock::now();
                if (now >= deadline) {
                    LOGW("wait_for_trace(%d): timed out after %lldms", pid,
                         static_cast<long long>(timeout.count()));
                    return false;
                }
                const auto rem_ms =
                    std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
                if (rem_ms > 0 && rem_ms < wait_ms) wait_ms = static_cast<long>(rem_ms);
            }
            struct timespec ts{.tv_sec = 0, .tv_nsec = wait_ms * 1000000L};
            nanosleep(&ts, nullptr);
            sleep_ms = std::min<long>(sleep_ms * 2, 5);
            continue;
        }

        // Check if the stop was caused by a PTRACE_EVENT_SECCOMP.
        // The event itself is the point: raising it overwrote ptrace_message with zero.
        if (*status >> 8 == (SIGTRAP | (PTRACE_EVENT_SECCOMP << 8))) {
            LOGV("seccomp event on pid %d cleared its ptrace event message", pid);
            if (!tracee_skip_syscall(pid)) {
                return false;
            }
            if (ptrace(PTRACE_CONT, pid, 0, 0) == -1) {
                PLOGE("ptrace(PTRACE_CONT) after seccomp event on pid %d", pid);
                return false;
            }
            sleep_ms = 1;
            continue;  // Continue waiting for the next *real* stop event.
        }

        // If the process terminated or signaled instead of stopping, it's an error.
        if (!WIFSTOPPED(*status)) {
            LOGE("process %d did not stop as expected: %s", pid, parse_status(*status).c_str());
            return false;
        }

        // It's a valid stop event that we need to handle, so we return.
        return true;
    }
}

namespace {
volatile sig_atomic_t g_ptrace_abort_requested = 0;
volatile sig_atomic_t g_remote_mutation_active = 0;
}  // namespace

void request_ptrace_abort() { g_ptrace_abort_requested = 1; }

bool is_ptrace_abort_requested() { return g_ptrace_abort_requested != 0; }

void set_remote_mutation_active(bool active) { g_remote_mutation_active = active ? 1 : 0; }

bool is_remote_mutation_active() { return g_remote_mutation_active != 0; }

std::string parse_status(int status) {
    char head[24];
    snprintf(head, sizeof(head), "0x%x ", status);
    std::string os = head;
    char buf[96];
    if (WIFEXITED(status)) {
        snprintf(buf, sizeof(buf), "exited with %d", WEXITSTATUS(status));
        os += buf;
    } else if (WIFSIGNALED(status)) {
        snprintf(buf, sizeof(buf), "signaled with %s(%d)", sigabbrev_np(WTERMSIG(status)),
                 WTERMSIG(status));
        os += buf;
    } else if (WIFSTOPPED(status)) {
        auto stop_sig = WSTOPSIG(status);
        snprintf(buf, sizeof(buf), "stopped by signal=%s(%d),event=%s", sigabbrev_np(stop_sig),
                 stop_sig, parse_ptrace_event(status));
        os += buf;
    } else {
        os += "unknown";
    }
    return os;
}

/**
 * @brief Gets the executable path of a process from /proc/[pid]/exe.
 * @return The path to the executable, or an empty string on failure.
 */
std::string get_program(int pid) {
    std::string path = "/proc/";
    path += std::to_string(pid);
    path += "/exe";
    char buf[PATH_MAX];
    auto sz = readlink(path.c_str(), buf, sizeof(buf) - 1);
    if (sz == -1) {
        PLOGE("readlink /proc/%d/exe", pid);
        return "";
    }
    buf[sz] = '\0';
    return buf;
}

/**
 * @brief Reads /proc/[pid]/comm, without the trailing newline.
 */
std::string get_comm(pid_t pid) {
    std::string path = "/proc/" + std::to_string(pid) + "/comm";
    auto file = std::unique_ptr<FILE, decltype(&fclose)>(fopen(path.c_str(), "re"), &fclose);
    if (file == nullptr) return "";

    char buf[64];
    if (fgets(buf, sizeof(buf), file.get()) == nullptr) return "";

    std::string comm(buf);
    while (!comm.empty() && (comm.back() == '\n' || comm.back() == '\0')) {
        comm.pop_back();
    }
    return comm;
}

/**
 * @brief Reads /proc/[pid]/cmdline as the argument vector it stores.
 */
std::vector<std::string> read_cmdline(pid_t pid) {
    std::vector<std::string> argv;
    std::string path = "/proc/" + std::to_string(pid) + "/cmdline";
    auto file = std::unique_ptr<FILE, decltype(&fclose)>(fopen(path.c_str(), "re"), &fclose);
    if (file == nullptr) return argv;

    // The arguments are NUL-separated. A process that rewrote argv[0] with a shorter name
    // leaves the rest of the original block zeroed, so empty entries are dropped rather
    // than reported as arguments.
    std::string arg;
    int ch;
    while ((ch = fgetc(file.get())) != EOF) {
        if (ch == '\0') {
            if (!arg.empty()) argv.push_back(arg);
            arg.clear();
        } else {
            arg.push_back(static_cast<char>(ch));
        }
    }
    if (!arg.empty()) argv.push_back(arg);
    return argv;
}

bool is_zygote_cmdline(pid_t pid) {
    auto argv = read_cmdline(pid);
    if (argv.empty()) return false;

    std::string_view name = argv.front();
    if (auto slash = name.rfind('/'); slash != std::string_view::npos) {
        name.remove_prefix(slash + 1);
    }
    if (name.starts_with("zygote")) return true;

    for (const auto &arg : argv) {
        if (arg == "--zygote") return true;
    }
    return false;
}

/**
 * @brief Reads the parent pid from /proc/[pid]/status.
 *
 * Parsed from status rather than stat, whose second field is a parenthesised comm that may
 * itself contain spaces and parentheses and so cannot be field-split safely.
 */
pid_t get_ppid(pid_t pid) {
    std::string path = "/proc/" + std::to_string(pid) + "/status";
    auto file = std::unique_ptr<FILE, decltype(&fclose)>(fopen(path.c_str(), "re"), &fclose);
    if (file == nullptr) return -1;

    char line[256];
    while (fgets(line, sizeof(line), file.get()) != nullptr) {
        int ppid = -1;
        if (sscanf(line, "PPid: %d", &ppid) == 1) return ppid;
    }
    return -1;
}

/**
 * @brief Reads the TracerPid field from /proc/[pid]/status.
 */
pid_t get_tracer_pid(pid_t pid) {
    std::string path = "/proc/" + std::to_string(pid) + "/status";
    auto file = std::unique_ptr<FILE, decltype(&fclose)>(fopen(path.c_str(), "re"), &fclose);
    if (file == nullptr) return -1;

    char line[256];
    while (fgets(line, sizeof(line), file.get()) != nullptr) {
        int tracer = -1;
        if (sscanf(line, "TracerPid: %d", &tracer) == 1) return tracer;
    }
    return -1;
}

/**
 * @brief Finds every live process whose /proc/[pid]/exe resolves to the given path.
 */
std::vector<pid_t> find_processes_by_exe(std::string_view exe) {
    std::vector<pid_t> found;

    auto dir = std::unique_ptr<DIR, decltype(&closedir)>(opendir("/proc"), &closedir);
    if (dir == nullptr) {
        PLOGE("opendir /proc");
        return found;
    }

    while (auto *entry = readdir(dir.get())) {
        char *end_ptr = nullptr;
        errno = 0;
        long value = strtol(entry->d_name, &end_ptr, 10);
        if (*end_ptr != '\0' || errno != 0 || value <= 0) continue;
        auto pid = static_cast<pid_t>(value);

        // Read the link directly instead of going through get_program(), which logs on
        // every failure. Most /proc entries here are processes we cannot or need not
        // inspect, so a failure is the normal case and not worth reporting.
        std::string path = "/proc/" + std::string(entry->d_name) + "/exe";
        char buf[PATH_MAX];
        auto len = readlink(path.c_str(), buf, sizeof(buf) - 1);
        if (len == -1) continue;
        buf[len] = '\0';

        if (exe == buf) found.push_back(pid);
    }

    return found;
}

/**
 * @brief Tests whether a library whose path contains the given suffix is mapped into a process.
 */
bool has_library_mapped(pid_t pid, std::string_view suffix) {
    for (const auto &info : MapInfo::Scan(std::to_string(pid))) {
        if (info.path.find(suffix) != std::string::npos) return true;
    }
    return false;
}

char get_process_state(pid_t pid) {
    std::string path = "/proc/" + std::to_string(pid) + "/status";
    auto file = std::unique_ptr<FILE, decltype(&fclose)>(fopen(path.c_str(), "re"), &fclose);
    if (file == nullptr) return '\0';

    char line[256];
    while (fgets(line, sizeof(line), file.get()) != nullptr) {
        char state = '\0';
        if (sscanf(line, "State: %c", &state) == 1) return state;
    }
    return '\0';
}

bool is_poll_syscall(long number) {
    switch (number) {
#ifdef SYS_poll
    case SYS_poll:
#endif
#ifdef SYS_ppoll
    case SYS_ppoll:
#endif
#ifdef SYS_ppoll_time64
    case SYS_ppoll_time64:
#endif
#ifdef SYS_epoll_wait
    case SYS_epoll_wait:
#endif
#ifdef SYS_epoll_pwait
    case SYS_epoll_pwait:
#endif
#ifdef SYS_epoll_pwait2
    case SYS_epoll_pwait2:
#endif
        return true;
    default:
        return false;
    }
}

bool is_zygote_idle(pid_t pid) {
    if (get_ppid(pid) != 1 || !is_zygote_cmdline(pid) || get_tracer_pid(pid) != 0 ||
        get_process_state(pid) != 'S' || !has_library_mapped(pid, "/libart.so")) {
        return false;
    }

    bool in_poll = false;
    {
        std::string syscall_path = "/proc/" + std::to_string(pid) + "/syscall";
        auto file =
            std::unique_ptr<FILE, decltype(&fclose)>(fopen(syscall_path.c_str(), "re"), &fclose);
        if (file != nullptr) {
            char buf[128]{};
            if (fgets(buf, sizeof(buf), file.get()) != nullptr) {
                long nr = -1;
                if (sscanf(buf, "%ld", &nr) == 1 && is_poll_syscall(nr)) {
                    in_poll = true;
                }
            }
        }
    }
    if (!in_poll) {
        std::string wchan_path = "/proc/" + std::to_string(pid) + "/wchan";
        auto file =
            std::unique_ptr<FILE, decltype(&fclose)>(fopen(wchan_path.c_str(), "re"), &fclose);
        if (file == nullptr) return false;
        char wait[80]{};
        const bool read_ok = fgets(wait, sizeof(wait), file.get()) != nullptr;
        if (!read_ok) return false;
        wait[strcspn(wait, "\n")] = '\0';
        in_poll = strcmp(wait, "do_sys_poll") == 0 || strcmp(wait, "do_poll") == 0 ||
                  strcmp(wait, "poll_schedule_timeout") == 0 || strcmp(wait, "ep_poll") == 0 ||
                  strcmp(wait, "do_epoll_wait") == 0;
    }
    if (!in_poll) return false;

    const std::string self_prog = get_program(pid);
    for (std::string_view exe : {"/system/bin/app_process64", "/system/bin/app_process32"}) {
        for (auto server : find_processes_by_exe(exe)) {
            if (get_comm(server) != "system_server") continue;
            const pid_t parent = get_ppid(server);
            if (parent == pid ||
                (parent > 1 && get_ppid(parent) == 1 && is_zygote_cmdline(parent) &&
                 get_program(parent) != self_prog)) {
                return true;
            }
        }
    }
    return false;
}

size_t read_boot_salt(std::string_view work_dir, char *out, size_t out_cap) {
    if (out != nullptr && out_cap > 0) out[0] = '\0';
    if (work_dir.empty() || out == nullptr || out_cap <= init_bridge::kSaltHexLen) {
        return 0;
    }

    std::string salt_path;
    salt_path.reserve(work_dir.size() + sizeof(init_bridge::kSaltFileName) - 1);
    salt_path.append(work_dir);
    salt_path.append(init_bridge::kSaltFileName);
    ScopedWipe wipe_path(salt_path);

    UniqueFd fd{open(salt_path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW)};
    if (!fd) {
        return 0;
    }

    std::array<char, 128> raw{};
    ScopedWipe wipe_raw(raw);
    size_t total = 0;
    while (total < raw.size() - 1) {
        const ssize_t n = read(fd.get(), raw.data() + total, raw.size() - 1 - total);
        if (n > 0) {
            total += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        break;
    }

    while (total > 0 &&
           (raw[total - 1] == '\n' || raw[total - 1] == '\r' || raw[total - 1] == ' ' ||
            raw[total - 1] == '\t')) {
        --total;
    }

    const std::string_view content(raw.data(), total);
    const size_t colon = content.find(':');
    if (colon == std::string_view::npos) {
        return 0;
    }
    const std::string_view salt = content.substr(colon + 1);
    if (salt.size() != init_bridge::kSaltHexLen) {
        return 0;
    }
    for (const char c : salt) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return 0;
        }
    }

    memcpy(out, salt.data(), init_bridge::kSaltHexLen);
    out[init_bridge::kSaltHexLen] = '\0';
    return init_bridge::kSaltHexLen;
}
