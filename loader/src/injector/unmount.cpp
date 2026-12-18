#include <sys/sysmacros.h>  // For makedev
#include <sys/types.h>

#include <algorithm>  // For std::sort
#include <cerrno>     // For errno
#include <cstring>    // For strerror
#include <cstdio>
#include <cstdlib>
#include <string>
#include <string_view>
#include <vector>

#include "logging.hpp"
#include "module.hpp"
#include "zygisk.hpp"

// Extremely fast inline string-to-int parser (avoids sscanf overhead)
static inline int fast_atoi(const char* str) {
    int val = 0;
    while (*str >= '0' && *str <= '9') {
        val = val * 10 + (*str++ - '0');
    }
    return val;
}

// Fast parser for major:minor device format
static inline bool parse_device(const char* str, unsigned int& maj, unsigned int& min) {
    maj = 0;
    min = 0;
    
    // Parse major
    while (*str >= '0' && *str <= '9') {
        maj = maj * 10 + (*str++ - '0');
    }
    if (*str != ':') return false;
    str++;
    
    // Parse minor
    while (*str >= '0' && *str <= '9') {
        min = min * 10 + (*str++ - '0');
    }
    return true;
}

// Use string_view for more efficient prefix checking
static bool starts_with(std::string_view str, std::string_view prefix) {
    return str.length() >= prefix.length() && str.compare(0, prefix.length(), prefix) == 0;
}

// Helper to extract the next token separated by a space
static std::string_view get_next_token(std::string_view& str) {
    size_t pos = str.find(' ');
    std::string_view token = str.substr(0, pos);
    if (pos != std::string_view::npos) {
        // Skip consecutive spaces
        size_t next_start = str.find_first_not_of(' ', pos);
        str = (next_start != std::string_view::npos) ? str.substr(next_start) : "";
    } else {
        str = "";
    }
    return token;
}

// Decode mountinfo octal escapes (e.g. \040 for space, \134 for backslash).
static std::string unescape_mountinfo_path(std::string_view raw) {
    if (raw.find('\\') == std::string_view::npos) {
        return std::string(raw);
    }
    std::string out;
    out.reserve(raw.size());
    for (size_t i = 0; i < raw.size();) {
        if (raw[i] == '\\' && i + 3 < raw.size() &&
            raw[i + 1] >= '0' && raw[i + 1] <= '3' &&
            raw[i + 2] >= '0' && raw[i + 2] <= '7' &&
            raw[i + 3] >= '0' && raw[i + 3] <= '7') {
            unsigned int val = static_cast<unsigned int>(((raw[i + 1] - '0') << 6) |
                                                         ((raw[i + 2] - '0') << 3) |
                                                         (raw[i + 3] - '0'));
            out.push_back(static_cast<char>(val));
            i += 4;
        } else {
            out.push_back(raw[i]);
            i += 1;
        }
    }
    return out;
}

static std::string unescape_overlay_path(std::string_view raw) {
    std::string decoded = unescape_mountinfo_path(raw);
    if (decoded.find('\\') == std::string::npos) {
        return decoded;
    }
    std::string out;
    out.reserve(decoded.size());
    for (size_t i = 0; i < decoded.size(); ++i) {
        if (decoded[i] == '\\' && i + 1 < decoded.size()) {
            out.push_back(decoded[++i]);
        } else {
            out.push_back(decoded[i]);
        }
    }
    return out;
}

static bool is_adb_path(std::string_view path) {
    return path == "/data/adb" || starts_with(path, "/data/adb/");
}

static bool is_adb_root(std::string_view root) {
    return root == "/adb" || starts_with(root, "/adb/") || is_adb_path(root);
}

template <typename Callback>
static bool for_each_unescaped_token(std::string_view str, char sep, Callback&& cb) {
    size_t start = 0;
    size_t backslashes = 0;
    for (size_t i = 0; i < str.size(); ++i) {
        if (str[i] == '\\') {
            ++backslashes;
            continue;
        }
        if (str[i] == sep && (backslashes % 2 == 0)) {
            if (cb(str.substr(start, i - start))) return true;
            start = i + 1;
        }
        backslashes = 0;
    }
    return cb(str.substr(start));
}

static bool is_adb_overlay(std::string_view fs_type, std::string_view fs_options) {
    if (fs_type != "overlay" && fs_type != "overlayfs") {
        return false;
    }
    return for_each_unescaped_token(fs_options, ',', [](std::string_view opt) {
        size_t eq = opt.find('=');
        if (eq == std::string_view::npos) return false;
        std::string_view key = opt.substr(0, eq);
        std::string_view val = opt.substr(eq + 1);
        if (key == "lowerdir") {
            return for_each_unescaped_token(val, ':', [](std::string_view seg) {
                std::string path = unescape_overlay_path(seg);
                return is_adb_path(path);
            });
        }
        if (key == "lowerdir+" || key == "datadir+" || key == "upperdir" || key == "workdir") {
            std::string path = unescape_overlay_path(val);
            return is_adb_path(path);
        }
        return false;
    });
}

std::vector<mount_info> parse_mount_info(const char* pid) {
    std::string path = "/proc/";
    path += pid;
    path += "/mountinfo";

    // fopen/getline instead of std::ifstream: iostreams pull libc++'s locale into the binary.
    FILE* file = fopen(path.c_str(), "re");
    if (file == nullptr) {
        PLOGE("open %s", path.c_str());
        return {};
    }

    std::vector<mount_info> result;
    std::string line;
    
    // Pre-allocate some memory to avoid frequent reallocations
    // 150 is a reasonable estimate for the number of mounts on an Android system
    result.reserve(150); 

    char* raw_line = nullptr;
    size_t raw_cap = 0;
    ssize_t raw_len;
    while ((raw_len = getline(&raw_line, &raw_cap, file)) != -1) {
        if (raw_len > 0 && raw_line[raw_len - 1] == '\n') raw_len--;
        line.assign(raw_line, raw_len);
        size_t separator_pos = line.find(" - ");
        if (separator_pos == std::string::npos) {
            LOGE("malformed line (no ' - ' separator): %s", line.c_str());
            continue;
        }

        mount_info info = {};
        info.raw_info = line;

        std::string_view part1(line.c_str(), separator_pos);
        std::string_view part2(line.c_str() + separator_pos + 3);

        // 1. Parse the first part
        std::string_view id_sv = get_next_token(part1);
        std::string_view parent_sv = get_next_token(part1);
        std::string_view device_sv = get_next_token(part1);
        info.root = unescape_mountinfo_path(get_next_token(part1));
        info.target = unescape_mountinfo_path(get_next_token(part1));
        info.vfs_options = part1; // Remaining string is vfs_options

        // Parse integers using fast_atoi (avoids sscanf overhead)
        info.id = fast_atoi(id_sv.data());
        info.parent = fast_atoi(parent_sv.data());

        // Parse the "major:minor" string using fast parser
        unsigned int maj = 0, min = 0;
        if (!parse_device(device_sv.data(), maj, min)) {
            LOGE("malformed line (invalid device format): %s", line.c_str());
            continue;
        }
        info.device = makedev(maj, min);

        // 4. Parse the second part of the line.
        info.type = get_next_token(part2);
        info.source = unescape_mountinfo_path(get_next_token(part2));
        info.fs_options = part2; // Remaining string is fs_options

        result.push_back(std::move(info));
    }
    free(raw_line);
    fclose(file);
    return result;
}

std::vector<mount_info> check_zygote_traces(uint32_t info_flags, size_t round,
                                            const char* proc_target) {
    std::vector<mount_info> traces;

    auto mount_infos = parse_mount_info(proc_target != nullptr ? proc_target : "self");
    if (mount_infos.empty()) {
        LOGV("mount info is empty or could not be parsed.");
        return traces;
    }

    std::string_view mount_source_name;
    std::string_view alt_mount_source_name;

    if (info_flags & PROCESS_ROOT_IS_APATCH) {
        mount_source_name = "APatch";
        alt_mount_source_name = "kpatch";
    } else if (info_flags & PROCESS_ROOT_IS_KSU) {
        mount_source_name = "KSU";
    } else if (info_flags & PROCESS_ROOT_IS_MAGISK) {
        mount_source_name = "magisk";
    } else {
        LOGE("could not determine root implementation, aborting unmount.");
        return traces;
    }

    std::vector<std::string_view> adb_loop_sources;
    for (const auto& info : mount_infos) {
        if (is_adb_path(info.target) && starts_with(info.source, "/dev/block/loop")) {
            if (std::find(adb_loop_sources.begin(), adb_loop_sources.end(),
                          std::string_view(info.source)) == adb_loop_sources.end()) {
                adb_loop_sources.push_back(info.source);
                LOGV("detected /data/adb loop device source: %s (at %s)", info.source.c_str(),
                     info.target.c_str());
            }
        }
    }

    for (const auto& info : mount_infos) {
        if (info.target == "/") continue;
        const bool matches_adb_loop =
            !adb_loop_sources.empty() &&
            std::find(adb_loop_sources.begin(), adb_loop_sources.end(),
                      std::string_view(info.source)) != adb_loop_sources.end();
        const bool should_unmount =
            is_adb_path(info.target) ||
            is_adb_root(info.root) ||
            (info.source == mount_source_name) ||
            (!alt_mount_source_name.empty() && info.source == alt_mount_source_name) ||
            matches_adb_loop ||
            is_adb_overlay(info.type, info.fs_options);

        if (should_unmount) {
            traces.push_back(info);
        }
    }

    if (traces.empty()) {
        LOGV("no relevant mount points found to unmount.");
        return traces;
    }

    // Sort the collected traces by mount ID in descending order for safe unmounting
    std::sort(traces.begin(), traces.end(),
              [](const mount_info& a, const mount_info& b) { return a.id > b.id; });

    LOGV("found %zu mounting traces in zygote [round: %zu].", traces.size(), round);

    return traces;
}
