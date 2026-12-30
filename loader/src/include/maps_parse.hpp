#pragma once

#include <cinttypes>
#include <cstdint>
#include <cstdio>

namespace maps_parse {

// Fields of one /proc/<pid>/maps line, in kernel order:
//   start-end perms offset dev_major:dev_minor inode [path]
// The inode is parsed into a uint64_t through SCNu64 on every ABI: on armeabi-v7a a
// 32-bit `unsigned long` / `%lu` silently truncates inodes above 2^32-1 and breaks
// lsplt::RegisterHook / dev+inode matching. Keeping the one format string here is what
// stops that regression from creeping back into individual scanners.
struct Fields {
    uintptr_t start = 0;
    uintptr_t end = 0;
    uintptr_t offset = 0;
    unsigned dev_major = 0;
    unsigned dev_minor = 0;
    uint64_t inode = 0;
};

// `perms` must hold at least 8 bytes, `path` at least 512. Both are reset first.
// Returns the number of converted fields (7 without a path, 8 with one).
inline int parse_line(const char *line, Fields &f, char *perms, char *path) noexcept {
    perms[0] = '\0';
    path[0] = '\0';
    return sscanf(line,
                  "%" SCNxPTR "-%" SCNxPTR " %7s %" SCNxPTR " %x:%x %" SCNu64 " %511[^\n]",
                  &f.start, &f.end, perms, &f.offset, &f.dev_major, &f.dev_minor, &f.inode, path);
}

}  // namespace maps_parse
