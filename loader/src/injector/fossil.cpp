#include "fossil.hpp"

#include <sys/mman.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string_view>

#include "logging.hpp"
#include "obfuscated_string.hpp"

namespace Fossil {

namespace {

constexpr size_t kFallbackStackWindowBytes = 256u * 1024u;
constexpr size_t kMinFsTypeLen = 2;
constexpr size_t kMaxFsTypeLen = 10;

// Obfuscated root/mountinfo inspection keywords so plaintext strings never appear
// in .rodata or .text immediate operands under -Oz -flto.
constexpr ObfuscatedString kKwKsu("KSU", 0x31);
constexpr ObfuscatedString kKwDebugRamdisk("/debug_ramdisk", 0x47);
constexpr ObfuscatedString kKwApatch("APATCH", 0x5d);
constexpr ObfuscatedString kKwDataAdb("/data/adb", 0x73);
constexpr ObfuscatedString kKwAdbModules("/adb/modules", 0x89);
constexpr ObfuscatedString kKwLoopDev("/dev/block/loop", 0xa3);

struct FcloseDeleter {
    void operator()(FILE* fp) const noexcept { fclose(fp); }
};

[[nodiscard]] size_t system_page_size() noexcept {
    const long sz = sysconf(_SC_PAGESIZE);
    return sz > 0 ? static_cast<size_t>(sz) : 4096u;
}

[[nodiscard]] bool read_cstring_view(const char*& cur, const char* limit, std::string_view& out,
                                     size_t max_len = SIZE_MAX) noexcept {
    if (cur >= limit) return false;
    const size_t avail = static_cast<size_t>(limit - cur);
    const size_t bound = (max_len < avail) ? (max_len + 1) : avail;
    const void* nul = memchr(cur, '\0', bound);
    if (nul == nullptr) return false;
    const size_t len = static_cast<size_t>(static_cast<const char*>(nul) - cur);
    if (len > max_len) return false;
    out = std::string_view(cur, len);
    cur += len + 1;
    return cur <= limit;
}

// Zero-allocation pre-filter mirroring MountArgv::parseFromMemory + passesHeuristics
// so scanning resident stack pages never heap-allocates std::string per offset.
[[nodiscard]] bool matches_mount_argv_candidate(const char* p, const char* limit) noexcept {
    if (p == nullptr || p >= limit || *p == '\0') return false;

    const char* cur = p;
    std::string_view source;
    std::string_view target;
    std::string_view fs_type;
    std::string_view options;

    if (!read_cstring_view(cur, limit, source) || source.empty()) return false;
    if (!read_cstring_view(cur, limit, target) || target.empty() || target[0] != '/') {
        return false;
    }
    if (!read_cstring_view(cur, limit, fs_type, kMaxFsTypeLen) || fs_type.size() < kMinFsTypeLen) {
        return false;
    }
    if (!read_cstring_view(cur, limit, options)) return false;
    if (static_cast<size_t>(limit - cur) < sizeof(uint32_t)) return false;
    if (options.find("seclabel") == std::string_view::npos) return false;
    return true;
}

}  // namespace

MountInfoEntry& MountInfoEntry::operator=(const MountInfoEntry& other) {
    if (this != &other) {
        wipe_buffer(source);
        wipe_buffer(target);
        wipe_buffer(filesystem_type);
        wipe_buffer(mount_options);
        source = other.source;
        target = other.target;
        filesystem_type = other.filesystem_type;
        mount_options = other.mount_options;
        is_suspicious = other.is_suspicious;
    }
    return *this;
}

MountInfoEntry& MountInfoEntry::operator=(MountInfoEntry&& other) noexcept {
    if (this != &other) {
        wipe_buffer(source);
        wipe_buffer(target);
        wipe_buffer(filesystem_type);
        wipe_buffer(mount_options);
        source = std::move(other.source);
        target = std::move(other.target);
        filesystem_type = std::move(other.filesystem_type);
        mount_options = std::move(other.mount_options);
        is_suspicious = other.is_suspicious;
        other.is_suspicious = false;
    }
    return *this;
}

MountInfoEntry::~MountInfoEntry() noexcept {
    wipe_buffer(source);
    wipe_buffer(target);
    wipe_buffer(filesystem_type);
    wipe_buffer(mount_options);
}

MountArgv& MountArgv::operator=(const MountArgv& other) {
    if (this != &other) {
        wipe_buffer(m_source);
        wipe_buffer(m_target);
        wipe_buffer(m_filesystem_type);
        wipe_buffer(m_mount_options);
        m_start_address = other.m_start_address;
        m_source = other.m_source;
        m_target = other.m_target;
        m_filesystem_type = other.m_filesystem_type;
        m_mount_options = other.m_mount_options;
        m_base_flags = other.m_base_flags;
        m_fossil_size = other.m_fossil_size;
        m_remnant_size = other.m_remnant_size;
        m_valid = other.m_valid;
    }
    return *this;
}

MountArgv& MountArgv::operator=(MountArgv&& other) noexcept {
    if (this != &other) {
        wipe_buffer(m_source);
        wipe_buffer(m_target);
        wipe_buffer(m_filesystem_type);
        wipe_buffer(m_mount_options);
        m_start_address = other.m_start_address;
        m_source = std::move(other.m_source);
        m_target = std::move(other.m_target);
        m_filesystem_type = std::move(other.m_filesystem_type);
        m_mount_options = std::move(other.m_mount_options);
        m_base_flags = other.m_base_flags;
        m_fossil_size = other.m_fossil_size;
        m_remnant_size = other.m_remnant_size;
        m_valid = other.m_valid;
        other.m_start_address = nullptr;
        other.m_base_flags = 0;
        other.m_fossil_size = 0;
        other.m_remnant_size = 0;
        other.m_valid = false;
    }
    return *this;
}

MountArgv::~MountArgv() noexcept {
    wipe_buffer(m_source);
    wipe_buffer(m_target);
    wipe_buffer(m_filesystem_type);
    wipe_buffer(m_mount_options);
}

MountArgv::MountArgv(const char* start, const char* search_limit) {
    parseFromMemory(start, search_limit);
}

MountArgv::MountArgv(const MountInfoEntry& clean_entry, const char* target_address,
                     uint32_t base_flags) {
    m_start_address = target_address;

    m_source = clean_entry.source;
    m_target = clean_entry.target;
    m_filesystem_type = clean_entry.filesystem_type;
    m_mount_options = clean_entry.mount_options;
    m_base_flags = base_flags;

    m_fossil_size = (m_source.length() + 1) + (m_target.length() + 1) +
                    (m_filesystem_type.length() + 1) + (m_mount_options.length() + 1) +
                    sizeof(uint32_t);

    m_remnant_size = 0;
    m_valid = true;
}

MountArgv MountArgv::find(char* search_from, char* search_to) {
    if (search_from == nullptr || search_to == nullptr || search_from >= search_to) {
        return MountArgv(nullptr, nullptr);
    }

    auto scan_resident_run = [](char* run_start, char* run_end) -> MountArgv {
        for (char* p = run_start; p < run_end; ++p) {
            if (!matches_mount_argv_candidate(p, run_end)) continue;
            MountArgv mount_argv(p, run_end);
            if (mount_argv.isValid() && mount_argv.passesHeuristics()) {
                LOGV("found a high-confidence fossil at address %p", static_cast<void*>(p));
                return mount_argv;
            }
        }
        return MountArgv(nullptr, nullptr);
    };

    const size_t pg = system_page_size();
    const uintptr_t raw_start = reinterpret_cast<uintptr_t>(search_from);
    const uintptr_t orig_end = reinterpret_cast<uintptr_t>(search_to);
    uintptr_t raw_end = orig_end;

    // Never scan at or above our own stack pointer: live stack frames and bionic_tls
    // (including mntent_strings populated by scrub_bionic_mntbuf) sit above SP and
    // would otherwise be matched and zeroed by cleanMemory().
    volatile char stack_probe = 0;
    const uintptr_t sp = reinterpret_cast<uintptr_t>(&stack_probe);
    const bool sp_in_range = (sp >= raw_start && sp <= raw_end);
    if (sp_in_range) {
        const uintptr_t sp_limit = (sp > 64) ? (sp - 64) : raw_start;
        raw_end = std::min(raw_end, sp_limit);
    }
    if (raw_start >= raw_end) {
        return MountArgv(nullptr, nullptr);
    }

    const uintptr_t aligned_start = raw_start & ~(static_cast<uintptr_t>(pg) - 1);
    const size_t aligned_len = static_cast<size_t>(raw_end - aligned_start);
    const size_t num_pages = (aligned_len + pg - 1) / pg;

    // Query page residency via mincore() so scanning an ~8 MiB main stack never
    // faults untouched zero pages into Zygote RSS (inherited by every forked app).
    std::vector<unsigned char> residency(num_pages, 0);
    if (mincore(reinterpret_cast<void*>(aligned_start), aligned_len, residency.data()) == 0) {
        size_t i = 0;
        while (i < num_pages) {
            if ((residency[i] & 1u) == 0) {
                ++i;
                continue;
            }
            size_t j = i + 1;
            while (j < num_pages && (residency[j] & 1u) != 0) {
                ++j;
            }
            const uintptr_t run_start = std::max(raw_start, aligned_start + i * pg);
            const uintptr_t run_end = std::min(raw_end, aligned_start + j * pg);
            if (run_start < run_end) {
                MountArgv found = scan_resident_run(reinterpret_cast<char*>(run_start),
                                                    reinterpret_cast<char*>(run_end));
                if (found.isValid()) return found;
            }
            i = j;
        }
        return MountArgv(nullptr, nullptr);
    }

    // Fallback if mincore() fails: scan [max(start, page_down(sp) - 256 KiB), raw_end).
    const uintptr_t sp_page = sp & ~(static_cast<uintptr_t>(pg) - 1);
    const uintptr_t sp_window =
        (sp_page > kFallbackStackWindowBytes) ? (sp_page - kFallbackStackWindowBytes) : 0;
    const uintptr_t fallback_start =
        sp_in_range
            ? std::max(raw_start, sp_window)
            : ((raw_end > kFallbackStackWindowBytes)
                   ? std::max(raw_start, raw_end - kFallbackStackWindowBytes)
                   : raw_start);
    if (fallback_start >= raw_end) {
        return MountArgv(nullptr, nullptr);
    }
    return scan_resident_run(reinterpret_cast<char*>(fallback_start),
                             reinterpret_cast<char*>(raw_end));
}

void MountArgv::writeToMemory() const {
    if (!isValid()) {
        LOGV("cannot write an invalid fossil to memory.");
        return;
    }

    LOGV("writing fossil data to %p...", static_cast<const void*>(m_start_address));
    char* ptr = const_cast<char*>(m_start_address);

    memcpy(ptr, m_source.c_str(), m_source.length() + 1);
    ptr += m_source.length() + 1;
    memcpy(ptr, m_target.c_str(), m_target.length() + 1);
    ptr += m_target.length() + 1;
    memcpy(ptr, m_filesystem_type.c_str(), m_filesystem_type.length() + 1);
    ptr += m_filesystem_type.length() + 1;
    memcpy(ptr, m_mount_options.c_str(), m_mount_options.length() + 1);
    ptr += m_mount_options.length() + 1;
    uint32_t flags = getBaseFlags();
    memcpy(ptr, &flags, sizeof(uint32_t));
}

void MountArgv::cleanMemory() const {
    if (!isValid()) {
        LOGV("cannot clean remnants of an invalid fossil.");
        return;
    }
    auto total_size = m_fossil_size + m_remnant_size;
    if (total_size > 0) {
        char* start_ptr = const_cast<char*>(m_start_address);
        LOGV("cleaning %zu bytes at address %p...", total_size,
             static_cast<const void*>(start_ptr));
        memset(start_ptr, 0, total_size);
        LOGV("memory cleaning complete.");
    }
}

// --- Accessors ---
bool MountArgv::isValid() const { return m_valid; }
const std::string& MountArgv::getSource() const { return m_source; }
const std::string& MountArgv::getTarget() const { return m_target; }
const std::string& MountArgv::getFilesystemType() const { return m_filesystem_type; }
const std::string& MountArgv::getMountOptions() const { return m_mount_options; }
uint32_t MountArgv::getBaseFlags() const { return m_base_flags; }
size_t MountArgv::getRemnantSize() const { return m_remnant_size; }
size_t MountArgv::getFossilSize() const { return m_fossil_size; }
const char* MountArgv::getStartAddress() const { return m_start_address; }

void MountArgv::dump(const char* summary) const {
#if defined(ZYGISK_INJECTOR_NO_LOG) || defined(LOG_DISABLED) || defined(NDEBUG)
    (void)summary;
    return;
#else
    if (!m_valid) {
        LOGD("MountArgvFossil is not valid.");
        return;
    }

    std::string text(m_source.size() + m_target.size() + m_filesystem_type.size() +
                         m_mount_options.size() + 512,
                     '\0');
    ScopedWipe wipe_text(text);
    int len = snprintf(text.data(), text.size(),
                       "--- Parsed Mount Argument Vector Fossil ---\n"
                       "\tStart Address:\t%p\n"
                       "\tFossil Size:\t%zu bytes\n"
                       "\tSource:\t\t\t'%s'\n"
                       "\tTarget:\t\t\t'%s'\n"
                       "\tFS Type:\t\t'%s'\n"
                       "\tOptions:\t\t'%s'\n"
                       "\tBase Flags:\t\t%#x\n"
                       "\tRemnant Size:\t%zu bytes (until '\\0\\0')\n"
                       "-------------------------------------------",
                       static_cast<const void*>(m_start_address), m_fossil_size, m_source.c_str(),
                       m_target.c_str(), m_filesystem_type.c_str(), m_mount_options.c_str(),
                       m_base_flags, m_remnant_size);
    text.resize(len > 0 ? std::min<size_t>(len, text.size() - 1) : 0);

    // Issue a single, atomic log call with the fully formatted string.
    LOGV("%s\n%s", summary, text.c_str());
#endif
}

// --- Private Implementation ---

void MountArgv::parseFromMemory(const char* start, const char* search_limit) {
    if (!start || !search_limit || start >= search_limit) return;

    m_start_address = start;
    const char* ptr = start;

    if (!parse_and_copy_string_field(m_source, ptr, search_limit)) return;
    if (!parse_and_copy_string_field(m_target, ptr, search_limit)) return;
    if (!parse_and_copy_string_field(m_filesystem_type, ptr, search_limit)) return;
    if (!parse_and_copy_string_field(m_mount_options, ptr, search_limit)) return;

    if (ptr + sizeof(uint32_t) > search_limit) return;
    memcpy(&m_base_flags, ptr, sizeof(uint32_t));
    const char* end_of_fossil = ptr + sizeof(uint32_t);

    const char* remnants_start = end_of_fossil;
    const char* remnants_end = find_double_null(remnants_start, search_limit);

    m_remnant_size = remnants_end ? (remnants_end - remnants_start) : 0;
    m_fossil_size = end_of_fossil - start;
    m_valid = true;
}

bool MountArgv::parse_and_copy_string_field(std::string& out_str, const char*& ptr,
                                            const char* limit) {
    const size_t avail = static_cast<size_t>(limit - ptr);
    const size_t len = strnlen(ptr, avail);
    if (len == avail) return false;

    out_str.assign(ptr, len);

    ptr += len + 1;
    return (ptr <= limit);
}

const char* MountArgv::find_double_null(const char* start, const char* limit) const {
    const char* p = start;
    while (p + 1 < limit) {
        if (*p == '\0' && *(p + 1) == '\0') return p;
        p++;
    }
    return nullptr;
}

bool MountArgv::passesHeuristics() const {
    if (!m_valid) return false;
    if (getTarget().empty() || getSource().empty() || getFilesystemType().empty()) return false;
    if (getTarget()[0] != '/') return false;
    size_t type_len = getFilesystemType().length();
    if (type_len > 10 || type_len < 2) return false;
    if (getMountOptions().find("seclabel") == std::string::npos) return false;
    return true;
}

// --- Standalone Function Implementations ---

// Pops the next whitespace-delimited token off the front of `s`.
static std::string_view next_token(std::string_view& s) {
    size_t begin = 0;
    while (begin < s.size() && std::isspace(static_cast<unsigned char>(s[begin]))) begin++;
    size_t end = begin;
    while (end < s.size() && !std::isspace(static_cast<unsigned char>(s[end]))) end++;
    std::string_view token = s.substr(begin, end - begin);
    s.remove_prefix(end);
    return token;
}

static MountInfoEntry parseMountInfoLine(std::string_view line) {
    MountInfoEntry entry;

    // The separator " - " divides the line into two main parts.
    size_t separator_pos = line.find(" - ");
    if (separator_pos == std::string_view::npos) {
        return entry;  // Malformed line
    }

    // Part 1: Before the separator. Contains the target mount point.
    std::string_view before = line.substr(0, separator_pos);

    // The mountinfo format has fixed fields before the target.
    // We must read and discard the first four fields to isolate the fifth.
    next_token(before);  // Field 1: mount-id
    next_token(before);  // Field 2: parent-id
    next_token(before);  // Field 3: major:minor
    next_token(before);  // Field 4: root

    // The fifth field is the target mount point.
    entry.target = std::string(next_token(before));

    // Part 2: After the separator. Contains fs-type, source, and superblock options.
    std::string_view after = line.substr(separator_pos + 3);

    // The first token is the filesystem type, the second is the source device.
    entry.filesystem_type = std::string(next_token(after));
    entry.source = std::string(next_token(after));

    // Everything that remains on the line is the superblock options.
    while (!after.empty() && std::isspace(static_cast<unsigned char>(after.front()))) {
        after.remove_prefix(1);
    }
    entry.mount_options = std::string(after);

    return entry;
}

std::vector<MountInfoEntry> parseMountInfo() {
    std::vector<MountInfoEntry> entries;
    std::array<char, 4096> io_buf{};
    ScopedWipe wipe_io(io_buf);
    std::unique_ptr<FILE, FcloseDeleter> mountinfo_file{fopen("/proc/self/mountinfo", "re")};
    if (!mountinfo_file) {
        LOGE("failed to open /proc/self/mountinfo");
        return entries;
    }
    setvbuf(mountinfo_file.get(), io_buf.data(), _IOFBF, io_buf.size());

    char kw_ksu_buf[kKwKsu.size()];
    ScopedWipe wipe_ksu(kw_ksu_buf);
    char kw_debug_buf[kKwDebugRamdisk.size()];
    ScopedWipe wipe_debug(kw_debug_buf);
    char kw_apatch_buf[kKwApatch.size()];
    ScopedWipe wipe_apatch(kw_apatch_buf);
    char kw_adb_buf[kKwDataAdb.size()];
    ScopedWipe wipe_adb(kw_adb_buf);
    char kw_modules_buf[kKwAdbModules.size()];
    ScopedWipe wipe_modules(kw_modules_buf);
    char kw_loop_buf[kKwLoopDev.size()];
    ScopedWipe wipe_loop(kw_loop_buf);

    const std::array<std::string_view, 6> keywords{
        kKwKsu.decode(kw_ksu_buf),
        kKwDebugRamdisk.decode(kw_debug_buf),
        kKwApatch.decode(kw_apatch_buf),
        kKwDataAdb.decode(kw_adb_buf),
        kKwAdbModules.decode(kw_modules_buf),
        kKwLoopDev.decode(kw_loop_buf),
    };

    std::array<char, 4096> raw_line{};
    ScopedWipe wipe_raw(raw_line);
    while (fgets(raw_line.data(), static_cast<int>(raw_line.size()), mountinfo_file.get()) !=
           nullptr) {
        size_t raw_len = strlen(raw_line.data());
        if (raw_len == raw_line.size() - 1 && raw_line[raw_len - 1] != '\n') {
            int ch = 0;
            while ((ch = fgetc(mountinfo_file.get())) != '\n' && ch != EOF) {
            }
        }
        while (raw_len > 0 && (raw_line[raw_len - 1] == '\n' || raw_line[raw_len - 1] == '\r')) {
            raw_line[--raw_len] = '\0';
        }
        const std::string_view line_view(raw_line.data(), raw_len);
        MountInfoEntry entry = parseMountInfoLine(line_view);

        for (const std::string_view keyword : keywords) {
            if (line_view.find(keyword) != std::string_view::npos) {
                entry.is_suspicious = true;
                break;
            }
        }

        entries.push_back(std::move(entry));
    }
    return entries;
}
}  // namespace Fossil
