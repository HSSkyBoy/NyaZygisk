#include "zn_hook.hpp"

#include <dlfcn.h>
#include <fcntl.h>
#include <linux/memfd.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <cerrno>
#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <tuple>
#include <vector>

#if defined(__riscv)
#include <dobby_compat.h>
#else
#include <bytehook.h>
#include <dobby.h>
#include <yukiplt.h>
#endif

#include <lsplt.hpp>

#include "elf_util.h"
#include "linker.hpp"
#include "logging.hpp"
#include "module.hpp"
#include "obfuscated_string.hpp"
#include "zygisk.hpp"

namespace zn::hook {

namespace {

struct ScopedWipeMapEntries {
    std::vector<znn::MapEntry>& maps;
    ~ScopedWipeMapEntries() noexcept {
        for (auto& m : maps) {
            wipe_buffer(m.path);
        }
        maps.clear();
        maps.shrink_to_fit();
    }
};

// Heap-allocate hook mutexes via lock-free atomic CAS so anonymous_memory mremap
// of libzygisk.so's .data/.bss VMA can never tear a live FUTEX_PRIVATE word.
std::mutex& getHeapMutex(std::atomic<std::mutex*>& slot) {
    std::mutex* m = slot.load(std::memory_order_acquire);
    if (m != nullptr) return *m;
    auto* fresh = new std::mutex();
    std::mutex* expected = nullptr;
    if (slot.compare_exchange_strong(expected, fresh, std::memory_order_acq_rel,
                                     std::memory_order_acquire)) {
        return *fresh;
    }
    delete fresh;
    return *expected;
}

// Non-allocating read-only accessor so Denylist / Excluded apps querying
// hasActiveHooks / slabCount / forEachSlab / trimIdleStorage never leak
// heap-allocated std::mutex objects right before musttail munmap().
std::mutex* tryGetHeapMutex(std::atomic<std::mutex*>& slot) noexcept {
    return slot.load(std::memory_order_acquire);
}

std::atomic<PltEngine> g_plt_engine{PltEngine::kYukiPlt};
std::atomic<bool> g_plt_engine_initialized{false};

#ifndef __riscv
std::atomic<bool> g_yukiplt_used{false};
std::atomic<bool> g_yukiplt_atfork_registered{false};
std::once_flag g_yukiplt_atfork_once;
std::once_flag g_bytehook_init_once;
std::atomic<bool> g_bytehook_attempted{false};
int g_bytehook_init_result = -1;

// Heap-owned callback context attached to PltChain and freed only after
// bytehook_unhook() completes, because ByteHook keeps bh_task_t live across
// subsequent DSO reloads.
struct ByteHookCbCtx {
    std::atomic<void**> orig_out{nullptr};
    std::atomic<bool> ok{false};
};

bool bytehookInit() {
    std::call_once(g_bytehook_init_once, [] {
        // Record the attempt BEFORE bytehook_init() because bytesig_init() installs
        // process-global SIGSEGV/SIGBUS handlers inside libzygisk.so .text before
        // bh_cfi_disable_slowpath() can fail (INITERR_CFI), leaving live handlers
        // even on partial-init failure.
        g_bytehook_attempted.store(true, std::memory_order_release);
        g_bytehook_init_result = bytehook_init(BYTEHOOK_MODE_MANUAL, false);
        if (g_bytehook_init_result == 0) {
            Dl_info dli{};
            if (dladdr(reinterpret_cast<const void*>(&bytehookInit), &dli) != 0 &&
                dli.dli_fname != nullptr && dli.dli_fname[0] != '\0') {
                bytehook_add_ignore(dli.dli_fname);
            }
            LOGI("ZN hook: ByteHook engine initialized successfully");
        }
    });
    if (g_bytehook_init_result != 0) {
        LOGE("ZN hook: bytehook_init failed: %d", g_bytehook_init_result);
        return false;
    }
    return true;
}

extern "C" void bytehookHookedCallback(bytehook_stub_t stub, int status_code,
                                       const char* caller_path_name, const char* sym_name,
                                       void* new_func, void* prev_func, void* arg) {
    (void)stub;
    (void)caller_path_name;
    (void)sym_name;
    (void)new_func;
    auto* ctx = static_cast<ByteHookCbCtx*>(arg);
    if (ctx == nullptr) return;
    // Handle both ORIG_ADDR (fired before the GOT write) and OK (after) so the
    // dispatch slot is populated before any concurrent caller can enter the hook.
    if ((status_code == BYTEHOOK_STATUS_CODE_ORIG_ADDR ||
         status_code == BYTEHOOK_STATUS_CODE_OK) &&
        prev_func != nullptr) {
        void** out = ctx->orig_out.load(std::memory_order_acquire);
        if (out != nullptr && __atomic_load_n(out, __ATOMIC_RELAXED) == nullptr) {
            __atomic_store_n(out, prev_func, __ATOMIC_RELEASE);
        }
    }
    if (status_code == BYTEHOOK_STATUS_CODE_OK) {
        ctx->ok.store(true, std::memory_order_release);
    }
}
#endif

// ---------------------------------------------------------------------------
// Paired RX / RW Tail-Jump Stub Pool
//
// Each slab maps 2 contiguous pages:
//   [base,      base + pg) : immutable PROT_READ | PROT_EXEC dispatch stubs
//   [base + pg, base + 2pg): permanently PROT_READ | PROT_WRITE void* target slots
//
// Every stub performs an ABI-transparent tail jump to *slot (preserving all
// argument/FP registers, stack layout, and return address). Updating a chain
// head or next link is a single atomic pointer store on the RW page — no
// mprotect, no W+X pages, and no icache flush on subsequent hooks/unhooks.
// Slabs are intentionally retained for process lifetime so in-flight threads
// executing a stub can never fault after an unhook.
// ---------------------------------------------------------------------------

struct StubSlot {
    void* code = nullptr;
    void** data = nullptr;

    explicit operator bool() const { return code != nullptr && data != nullptr; }
};

class StubPool {
public:
#if defined(__arm__)
    static constexpr size_t kSlotSize = 20;
#else
    static constexpr size_t kSlotSize = 16;
#endif

    static StubSlot alloc(void* initial_target) {
        std::lock_guard<std::mutex> lk(mutex());
        if (slabs_.empty() || slabs_.back().next_idx >= slabs_.back().capacity) {
            if (!allocateSlabLocked()) {
                return {};
            }
        }
        Slab& slab = slabs_.back();
        const size_t idx = slab.next_idx++;
        StubSlot slot;
        slot.code = reinterpret_cast<void*>(slab.code_base + idx * kSlotSize);
        slot.data = reinterpret_cast<void**>(slab.data_base) + idx;
        __atomic_store_n(slot.data, initial_target, __ATOMIC_RELEASE);
        return slot;
    }

    static size_t slabCount() {
        std::mutex* m = tryMutex();
        if (m == nullptr) return 0;
        std::lock_guard<std::mutex> lk(*m);
        return slabs_.size();
    }

    static void forEachSlab(void (*fn)(uintptr_t code_base, size_t size, void* arg), void* arg) {
        if (fn == nullptr) return;
        std::mutex* m = tryMutex();
        if (m == nullptr) return;
        std::vector<std::pair<uintptr_t, size_t>> snapshot;
        {
            std::lock_guard<std::mutex> lk(*m);
            snapshot.reserve(slabs_.size());
            for (const auto& slab : slabs_) {
                if (slab.data_base > slab.code_base) {
                    snapshot.emplace_back(slab.code_base, slab.data_base - slab.code_base);
                }
            }
        }
        for (const auto& [code_base, size] : snapshot) {
            fn(code_base, size, arg);
        }
    }

    static std::mutex& mutex() { return getHeapMutex(mutex_ptr_); }
    static std::mutex* tryMutex() noexcept { return tryGetHeapMutex(mutex_ptr_); }

private:
    struct Slab {
        uintptr_t code_base = 0;
        uintptr_t data_base = 0;
        size_t capacity = 0;
        size_t next_idx = 0;
    };

    static bool emitTailJump(uint8_t* code, uintptr_t code_addr, uintptr_t data_addr) {
#if defined(__aarch64__)
        const int64_t delta = static_cast<int64_t>(data_addr) - static_cast<int64_t>(code_addr + 8);
        if ((delta & 3) != 0 || delta < -(1LL << 20) || delta >= (1LL << 20)) {
            return false;
        }
        const uint32_t imm19 = static_cast<uint32_t>(delta >> 2) & 0x7ffffu;
        const uint32_t insns[4] = {
            0xd50324dfu,                     // bti jc (NOP without FEAT_BTI)
            0xd50339bfu,                     // dmb ishld (orders GOT load before slot load)
            0x58000010u | (imm19 << 5),      // ldr x16, [pc, #delta]
            0xd61f0200u,                     // br  x16 (BTI-c compatible)
        };
        memcpy(code, insns, sizeof(insns));
        return true;
#elif defined(__arm__)
        (void)code_addr;
        // ARM-mode interworking stub: reaches any 32-bit data_addr regardless of page size
        // and branches cleanly to both ARM (bit0=0) and Thumb (bit0=1) targets.
        // dmb ish orders the caller's GOT load before loading *data_addr on ARMv7 SMP.
        const uint32_t insns[5] = {
            0xe59fc008u,                          // ldr ip, [pc, #8]  (loads data_addr at +16)
            0xf57ff05bu,                          // dmb ish
            0xe59cc000u,                          // ldr ip, [ip, #0]  (loads *data_addr)
            0xe12fff1cu,                          // bx  ip
            static_cast<uint32_t>(data_addr),     // .word data_addr
        };
        static_assert(sizeof(insns) == kSlotSize);
        memcpy(code, insns, sizeof(insns));
        return true;
#elif defined(__x86_64__)
        const int64_t disp = static_cast<int64_t>(data_addr) - static_cast<int64_t>(code_addr + 10);
        if (disp < INT32_MIN || disp > INT32_MAX) {
            return false;
        }
        const int32_t disp32 = static_cast<int32_t>(disp);
        memset(code, 0x90, kSlotSize);
        code[0] = 0xf3;  // endbr64
        code[1] = 0x0f;
        code[2] = 0x1e;
        code[3] = 0xfa;
        code[4] = 0xff;  // jmp qword ptr [rip + disp32]
        code[5] = 0x25;
        memcpy(code + 6, &disp32, sizeof(disp32));
        return true;
#elif defined(__i386__)
        (void)code_addr;
        const uint32_t abs_addr = static_cast<uint32_t>(data_addr);
        memset(code, 0x90, kSlotSize);
        code[0] = 0xff;  // jmp dword ptr [abs_addr]
        code[1] = 0x25;
        memcpy(code + 2, &abs_addr, sizeof(abs_addr));
        return true;
#elif defined(__riscv) && __riscv_xlen == 64
        const int64_t delta = static_cast<int64_t>(data_addr) - static_cast<int64_t>(code_addr);
        if (delta < -(1LL << 31) || delta >= (1LL << 31) - 0x800) {
            return false;
        }
        const int32_t hi20 = static_cast<int32_t>((delta + 0x800) & ~0xfffLL);
        const int32_t lo12 = static_cast<int32_t>(delta - hi20);
        const uint32_t insns[4] = {
            static_cast<uint32_t>(hi20) | (6u << 7) | 0x17u,                        // auipc t1, hi20
            0x0220000fu,                                                            // fence r, r
            ((static_cast<uint32_t>(lo12) & 0xfffu) << 20) | (6u << 15) | (3u << 12) |
                (6u << 7) | 0x03u,                                                  // ld t1, lo12(t1)
            (6u << 15) | 0x67u,                                                     // jr t1
        };
        static_assert(sizeof(insns) == kSlotSize);
        memcpy(code, insns, sizeof(insns));
        return true;
#else
        (void)code;
        (void)code_addr;
        (void)data_addr;
        return false;
#endif
    }

    static bool mapCodeViaMemfd(uintptr_t code_base, size_t pg) {
        int mfd = static_cast<int>(syscall(__NR_memfd_create, "data-code-cache", MFD_CLOEXEC));
        if (mfd < 0) {
            PLOGE("ZN hook: memfd_create for stub slab failed");
            return false;
        }
        const auto* src = reinterpret_cast<const uint8_t*>(code_base);
        size_t written = 0;
        while (written < pg) {
            ssize_t n = write(mfd, src + written, pg - written);
            if (n > 0) {
                written += static_cast<size_t>(n);
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else {
                PLOGE("ZN hook: write stub slab memfd failed");
                close(mfd);
                return false;
            }
        }
        void* rx = mmap(reinterpret_cast<void*>(code_base), pg, PROT_READ | PROT_EXEC,
                        MAP_PRIVATE | MAP_FIXED, mfd, 0);
        close(mfd);
        if (rx == MAP_FAILED) {
            PLOGE("ZN hook: mmap(PROT_READ|PROT_EXEC) stub slab memfd failed");
            return false;
        }
        __builtin___clear_cache(reinterpret_cast<char*>(code_base),
                                reinterpret_cast<char*>(code_base + pg));
        return true;
    }

    static bool allocateSlabLocked() {
        long raw_pg = sysconf(_SC_PAGESIZE);
        const size_t pg = raw_pg > 0 ? static_cast<size_t>(raw_pg) : 4096;
        void* mem = mmap(nullptr, pg * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (mem == MAP_FAILED) {
            PLOGE("ZN hook: mmap stub slab failed");
            return false;
        }

        const uintptr_t code_base = reinterpret_cast<uintptr_t>(mem);
        const uintptr_t data_base = code_base + pg;
        const size_t cap_code = pg / kSlotSize;
        const size_t cap_data = pg / sizeof(void*);
        const size_t capacity = cap_code < cap_data ? cap_code : cap_data;

        for (size_t i = 0; i < capacity; ++i) {
            const uintptr_t caddr = code_base + i * kSlotSize;
            const uintptr_t daddr = data_base + i * sizeof(void*);
            if (!emitTailJump(reinterpret_cast<uint8_t*>(caddr), caddr, daddr)) {
                munmap(mem, pg * 2);
                LOGE("ZN hook: failed to emit tail-jump stub");
                return false;
            }
        }

        __builtin___clear_cache(reinterpret_cast<char*>(code_base),
                                reinterpret_cast<char*>(code_base + pg));

        bool via_memfd = false;
        if (mprotect(reinterpret_cast<void*>(code_base), pg, PROT_READ | PROT_EXEC) != 0) {
            // Restricted domains such as system_server (or MDWE-enforced processes) deny
            // anonymous RW->RX transitions; fall back to a file-backed RX mapping from a
            // closed memfd ("data-code-cache", avoiding collision with ART's singleton
            // "jit-cache" inode checks) while keeping the adjacent anonymous RW slot page.
            LOGI("ZN hook: anonymous RX stub mprotect denied (%s), falling back to closed memfd",
                 strerror(errno));
            if (!mapCodeViaMemfd(code_base, pg)) {
                munmap(mem, pg * 2);
                return false;
            }
            via_memfd = true;
        }

        register_cfi_unchecked(code_base, pg);

        slabs_.push_back(Slab{code_base, data_base, capacity, 0});
        LOGV("ZN hook: allocated W^X RX/RW stub slab at %p (capacity=%zu, rx=%s)", mem, capacity,
             via_memfd ? "memfd" : "anon");
        return true;
    }

    static inline std::atomic<std::mutex*> mutex_ptr_{nullptr};
    static inline std::vector<Slab> slabs_;
};

// ---------------------------------------------------------------------------
// Caller DSO identification (for out-of-order inlineUnhook)
// ---------------------------------------------------------------------------

struct DsoIdentity {
    enum class Kind { kNone, kCustomImage, kDlBase, kMapInode, kMapRange };
    Kind kind = Kind::kNone;
    uintptr_t a = 0;
    uintptr_t b = 0;

    bool valid() const { return kind != Kind::kNone; }
    bool operator==(const DsoIdentity& o) const { return kind == o.kind && a == o.a && b == o.b; }
};

DsoIdentity identifyDso(const void* ptr, const std::vector<znn::MapEntry>* cached_maps) {
    if (!ptr) return {};
    uintptr_t addr = reinterpret_cast<uintptr_t>(ptr);
#if defined(__arm__)
    addr &= ~uintptr_t{1};
#endif

    if (auto img = linker::FindImageByAddress(reinterpret_cast<const void*>(addr))) {
        return {DsoIdentity::Kind::kCustomImage, img->map_start(), img->size()};
    }

    Dl_info info{};
    if (dladdr(reinterpret_cast<const void*>(addr), &info) != 0 && info.dli_fbase != nullptr) {
        return {DsoIdentity::Kind::kDlBase, reinterpret_cast<uintptr_t>(info.dli_fbase), 0};
    }

    std::vector<znn::MapEntry> local_maps;
    ScopedWipeMapEntries wipe_local_maps{local_maps};
    const auto& maps = cached_maps ? *cached_maps : (local_maps = znn::parseMaps("self"));
    for (const auto& m : maps) {
        if (addr >= m.start && addr < m.end) {
            if (m.inode != 0) {
                return {DsoIdentity::Kind::kMapInode, static_cast<uintptr_t>(m.dev),
                        static_cast<uintptr_t>(m.inode)};
            }
            return {DsoIdentity::Kind::kMapRange, m.start, m.end};
        }
    }
    return {};
}

// ---------------------------------------------------------------------------
// Inline Hook Chain Manager
// ---------------------------------------------------------------------------

struct InlineNode {
    void* handler = nullptr;
    StubSlot next_slot;
    void* installer_caller = nullptr;
};

struct InlineChain {
    void* raw_target = nullptr;
    void* real_orig = nullptr;
    StubSlot head_slot;
    // Front = most recently installed hook (invoked first by head_slot).
    std::deque<InlineNode> nodes;
};

std::atomic<std::mutex*> g_inline_mutex_ptr{nullptr};
std::mutex& inlineMutex() { return getHeapMutex(g_inline_mutex_ptr); }
std::map<uintptr_t, InlineChain> g_inline_chains;
std::set<uintptr_t> g_direct_inline_targets;

uintptr_t normalizeTargetKey(void* target) {
    uintptr_t key = reinterpret_cast<uintptr_t>(target);
#if defined(__arm__)
    key &= ~uintptr_t{1};
#endif
    return key;
}

#ifndef __riscv
struct UnhookCowDiscardCtx {
    bool armed = false;
    uintptr_t retiring_key = 0;
};

// Plain file-scope state (protected by inlineMutex() across all reads/writes).
// Do NOT use TLS keywords here: Android minSdk < 29 pulls in compiler-rt emutls,
// which registers a process-wide pthread_key destructor inside libzygisk.so .text
// that dangles and can SIGSEGV on thread exit after musttail munmap().
UnhookCowDiscardCtx g_unhook_cow_ctx{};
bool g_dobby_patch_ok = true;
bool g_skip_dobby_patch = false;
uintptr_t g_dobby_saved_page = 0;
int g_dobby_saved_prot = 0;
bool g_dobby_saved_valid = false;
bool g_dobby_saved_restored = false;

// Zero-allocation, stack-buffered /proc/self/maps protection query for up to 2 pages.
// Defaults to PROT_READ | PROT_EXEC on error or spans > 2 pages. Intentionally omits
// PROT_BTI because Dobby inline-hook trampolines do not emit BTI landing pads.
void readPageProts(uintptr_t first_page, size_t span, size_t pg, int out_prot[2]) noexcept {
    out_prot[0] = PROT_READ | PROT_EXEC;
    out_prot[1] = PROT_READ | PROT_EXEC;
    if (pg == 0 || span == 0 || span > 2 * pg) return;

    const size_t num_pages = (span > pg) ? 2 : 1;
    bool found[2] = {false, false};
    size_t found_count = 0;

    int fd = -1;
    do {
        fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) return;

    std::array<char, 4096> buf{};
    ScopedWipe wipe_buf(buf);
    std::array<char, 128> line{};
    ScopedWipe wipe_line(line);
    size_t line_len = 0;

    auto process_line = [&]() {
        if (line_len == 0) return;
        line[line_len] = '\0';
        uintptr_t start = 0;
        uintptr_t end = 0;
        char perms[8] = {};
        if (sscanf(line.data(), "%" SCNxPTR "-%" SCNxPTR " %7s", &start, &end, perms) == 3) {
            int p = 0;
            if (perms[0] == 'r') p |= PROT_READ;
            if (perms[1] == 'w') p |= PROT_WRITE;
            if (perms[2] == 'x') p |= PROT_EXEC;
            for (size_t i = 0; i < num_pages; ++i) {
                if (found[i]) continue;
                const uintptr_t page_addr = first_page + i * pg;
                if (page_addr >= start && page_addr < end) {
                    out_prot[i] = p;
                    found[i] = true;
                    ++found_count;
                }
            }
        }
        line_len = 0;
    };

    while (found_count < num_pages) {
        ssize_t n = 0;
        do {
            n = read(fd, buf.data(), buf.size());
        } while (n < 0 && errno == EINTR);
        if (n <= 0) break;
        for (ssize_t i = 0; i < n && found_count < num_pages; ++i) {
            const char c = buf[static_cast<size_t>(i)];
            if (c == '\n') {
                process_line();
            } else if (line_len + 1 < line.size()) {
                line[line_len++] = c;
            }
        }
    }
    if (found_count < num_pages && line_len > 0) {
        process_line();
    }
    close(fd);
}

// Captures the target page's original protection BEFORE DobbyHook() runs, because
// Dobby's FunctionInlineHook strips PROT_WRITE via OSMemory::SetPermission(..., RX)
// before calling DobbyCodePatch(). On 16 KiB page devices with 4 KiB-aligned ELFs,
// stripping PROT_WRITE from a shared RX/RW boundary page faults data writes.
// Must be constructed while holding inlineMutex().
class ScopedDobbyPageProtGuard {
public:
    explicit ScopedDobbyPageProtGuard(void* target) {
        const long raw_pg = sysconf(_SC_PAGESIZE);
        pg_ = raw_pg > 0 ? static_cast<size_t>(raw_pg) : 4096;
        uintptr_t addr = reinterpret_cast<uintptr_t>(target);
#if defined(__arm__)
        addr &= ~uintptr_t{1};
#endif
        page_ = addr & ~(pg_ - 1);
        int prots[2] = {PROT_READ | PROT_EXEC, PROT_READ | PROT_EXEC};
        readPageProts(page_, pg_, pg_, prots);
        saved_prot_ = prots[0];
        g_dobby_saved_page = page_;
        g_dobby_saved_prot = saved_prot_;
        g_dobby_saved_valid = true;
        g_dobby_saved_restored = false;
    }

    ~ScopedDobbyPageProtGuard() {
        const bool already_restored = g_dobby_saved_restored;
        g_dobby_saved_valid = false;
        g_dobby_saved_restored = false;
        g_dobby_saved_page = 0;
        g_dobby_saved_prot = 0;
        if (!already_restored && (saved_prot_ & PROT_WRITE) != 0) {
            const int restore = saved_prot_ | PROT_READ | PROT_EXEC;
            if (mprotect(reinterpret_cast<void*>(page_), pg_, restore) != 0) {
                LOGW("ZN hook: failed to restore RWX page prot at %p: %s",
                     reinterpret_cast<void*>(page_), strerror(errno));
            }
        }
    }

    ScopedDobbyPageProtGuard(const ScopedDobbyPageProtGuard&) = delete;
    ScopedDobbyPageProtGuard& operator=(const ScopedDobbyPageProtGuard&) = delete;

private:
    uintptr_t page_ = 0;
    size_t pg_ = 4096;
    int saved_prot_ = PROT_READ | PROT_EXEC;
};
#endif

// True when [patch_start_page, patch_end_page) belongs exclusively to a clean,
// file-backed, non-writable MAP_PRIVATE code VMA (such as libc.so / libselinux.so)
// and contains no other active inline hooks. Must be called with g_inline_mutex held.
bool canDiscardCodeCowPagesLocked(uintptr_t patch_start_page, uintptr_t patch_end_page,
                                  uintptr_t retiring_key) {
    constexpr size_t kMaxDetourBytes = 32;
    auto overlaps = [&](uintptr_t other_key) {
        if (other_key == retiring_key) return false;
        const uintptr_t other_end = other_key + kMaxDetourBytes;
        return other_key < patch_end_page && other_end > patch_start_page;
    };
    for (const auto& [other_key, _] : g_inline_chains) {
        if (overlaps(other_key)) return false;
    }
    for (uintptr_t other_key : g_direct_inline_targets) {
        if (overlaps(other_key)) return false;
    }

    auto maps = znn::parseMaps("self");
    ScopedWipeMapEntries wipe_maps{maps};
    uintptr_t cursor = patch_start_page;
    while (cursor < patch_end_page) {
        bool covered = false;
        for (const auto& m : maps) {
            if (cursor < m.start || cursor >= m.end) continue;
            if (!m.is_private || m.inode == 0 || (m.perms & PROT_WRITE) != 0 ||
                !(m.perms & PROT_EXEC) || m.path.empty() || m.path[0] != '/' ||
                m.path.starts_with("/memfd:") || m.path.ends_with(" (deleted)")) {
                return false;
            }
            cursor = m.end < patch_end_page ? m.end : patch_end_page;
            covered = true;
            break;
        }
        if (!covered) return false;
    }
    return true;
}

}  // namespace

#ifndef __riscv
// Overrides Dobby's default code-patch-tool-posix.cc (from libdobby.a) so that:
//   1. Unhooking the last inline hook on a read-only file-backed system library
//      discards the COW page via MADV_DONTNEED instead of mprotect(RWX), avoiding
//      SELinux execmod/execmem AVC denials in app domains and leaving zero
//      Private_Dirty pages in /proc/self/smaps.
//   2. Any mprotect(RWX) failure (e.g. restricted SELinux domain or MDWE) fails
//      closed instead of blindly calling memcpy() and crashing with SIGSEGV.
//   3. Original per-page PROT_WRITE bits (e.g. shared RX/RW boundary pages on
//      16 KiB page devices running 4 KiB-aligned ELFs) are preserved on restore.
extern "C" [[gnu::visibility("hidden")]] MemoryOperationError DobbyCodePatch(
    void* address, uint8_t* buffer, uint32_t buffer_size) {
    if (zn::hook::g_skip_dobby_patch) {
        return kMemoryOperationSuccess;
    }
    if (!address || !buffer || buffer_size == 0) {
        zn::hook::g_dobby_patch_ok = false;
        return kMemoryOperationError;
    }

    const long raw_pg = sysconf(_SC_PAGESIZE);
    const size_t pg = raw_pg > 0 ? static_cast<size_t>(raw_pg) : 4096;
    const uintptr_t start_addr = reinterpret_cast<uintptr_t>(address);
    const uintptr_t end_addr = start_addr + buffer_size;
    const uintptr_t patch_start_page = start_addr & ~(pg - 1);
    const uintptr_t patch_end_page = ((end_addr - 1) & ~(pg - 1)) + pg;
    const size_t span = patch_end_page - patch_start_page;

    if (zn::hook::g_unhook_cow_ctx.armed &&
        zn::hook::canDiscardCodeCowPagesLocked(patch_start_page, patch_end_page,
                                               zn::hook::g_unhook_cow_ctx.retiring_key)) {
        if (madvise(reinterpret_cast<void*>(patch_start_page), span, MADV_DONTNEED) == 0) {
            __builtin___clear_cache(reinterpret_cast<char*>(start_addr),
                                    reinterpret_cast<char*>(end_addr));
            if (memcmp(address, buffer, buffer_size) == 0) {
                LOGV("ZN inlineUnhook: restored [%p, %p) to clean file pages via MADV_DONTNEED",
                     reinterpret_cast<void*>(patch_start_page),
                     reinterpret_cast<void*>(patch_end_page));
                zn::hook::g_dobby_patch_ok = true;
                return kMemoryOperationSuccess;
            }
            LOGW("ZN inlineUnhook: clean file bytes at %p differ from saved prologue, trying "
                 "mprotect fallback",
                 address);
        } else {
            LOGW("ZN inlineUnhook: MADV_DONTNEED failed for [%p, %p): %s, trying mprotect fallback",
                 reinterpret_cast<void*>(patch_start_page), reinterpret_cast<void*>(patch_end_page),
                 strerror(errno));
        }
    }

    int orig_prot[2] = {PROT_READ | PROT_EXEC, PROT_READ | PROT_EXEC};
    zn::hook::readPageProts(patch_start_page, span, pg, orig_prot);
    if (zn::hook::g_dobby_saved_valid) {
        if (patch_start_page == zn::hook::g_dobby_saved_page) {
            orig_prot[0] |= zn::hook::g_dobby_saved_prot;
        }
        if (span > pg && patch_start_page + pg == zn::hook::g_dobby_saved_page) {
            orig_prot[1] |= zn::hook::g_dobby_saved_prot;
        }
    }
    orig_prot[0] |= PROT_READ | PROT_EXEC;
    orig_prot[1] |= PROT_READ | PROT_EXEC;

    if (mprotect(reinterpret_cast<void*>(patch_start_page), span,
                 PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        LOGW("ZN hook: DobbyCodePatch mprotect(RWX) denied for [%p, %p): %s",
             reinterpret_cast<void*>(patch_start_page), reinterpret_cast<void*>(patch_end_page),
             strerror(errno));
        zn::hook::g_dobby_patch_ok = false;
        return kMemoryOperationError;
    }

    memcpy(address, buffer, buffer_size);

    bool restore_ok = true;
    if (span <= pg || orig_prot[0] == orig_prot[1]) {
        if (mprotect(reinterpret_cast<void*>(patch_start_page), span, orig_prot[0]) != 0) {
            restore_ok = false;
            LOGW("ZN hook: DobbyCodePatch restore mprotect(0x%x) failed for [%p, %p): %s",
                 orig_prot[0], reinterpret_cast<void*>(patch_start_page),
                 reinterpret_cast<void*>(patch_end_page), strerror(errno));
        }
    } else {
        if (mprotect(reinterpret_cast<void*>(patch_start_page), pg, orig_prot[0]) != 0) {
            restore_ok = false;
            LOGW("ZN hook: DobbyCodePatch restore mprotect(0x%x) failed for [%p, %p): %s",
                 orig_prot[0], reinterpret_cast<void*>(patch_start_page),
                 reinterpret_cast<void*>(patch_start_page + pg), strerror(errno));
        }
        if (mprotect(reinterpret_cast<void*>(patch_start_page + pg), span - pg, orig_prot[1]) !=
            0) {
            restore_ok = false;
            LOGW("ZN hook: DobbyCodePatch restore mprotect(0x%x) failed for [%p, %p): %s",
                 orig_prot[1], reinterpret_cast<void*>(patch_start_page + pg),
                 reinterpret_cast<void*>(patch_end_page), strerror(errno));
        }
    }
    if (restore_ok && zn::hook::g_dobby_saved_valid &&
        (patch_start_page == zn::hook::g_dobby_saved_page ||
         (span > pg && patch_start_page + pg == zn::hook::g_dobby_saved_page))) {
        zn::hook::g_dobby_saved_restored = true;
    }

    __builtin___clear_cache(reinterpret_cast<char*>(start_addr),
                            reinterpret_cast<char*>(end_addr));
    zn::hook::g_dobby_patch_ok = true;
    return kMemoryOperationSuccess;
}
#endif

namespace {

// ---------------------------------------------------------------------------
// PLT Hook Chain Manager
// ---------------------------------------------------------------------------

struct PltKey {
    dev_t dev = 0;
    ino_t inode = 0;
    uintptr_t header_offset = 0;
    uintptr_t header = 0;
    std::string symbol;

    bool operator<(const PltKey& o) const {
        return std::tie(dev, inode, header_offset, header, symbol) <
               std::tie(o.dev, o.inode, o.header_offset, o.header, o.symbol);
    }
};

struct PltImage {
    dev_t dev = 0;
    ino_t inode = 0;
    uintptr_t header = 0;
    uintptr_t header_offset = 0;
    size_t file_span = 0;
    std::string path;
};

struct PltNode {
    void* handler = nullptr;
    StubSlot next_slot;   // Used when chain->uses_stub == true
    void* direct_prev = nullptr;  // Used when chain->uses_stub == false
};

struct PltChain {
    PltEngine backend = PltEngine::kLsplt;
    bool uses_stub = false;
    size_t file_span = 0;
    void* real_orig = nullptr;
    StubSlot head_slot;
#ifndef __riscv
    bytehook_stub_t bh_stub = nullptr;
    std::unique_ptr<ByteHookCbCtx> bh_ctx;
    yukiplt_c_handle yuki_handle{0};
#endif
    // Front = most recently installed hook (invoked first).
    std::deque<PltNode> nodes;
};

std::atomic<std::mutex*> g_plt_mutex_ptr{nullptr};
std::mutex& pltMutex() { return getHeapMutex(g_plt_mutex_ptr); }
std::map<PltKey, PltChain> g_plt_chains;

bool isRangeReadableInMaps(const std::vector<znn::MapEntry>& maps, uintptr_t addr, size_t len) {
    if (len == 0) return true;
    uintptr_t end = 0;
    if (__builtin_add_overflow(addr, len, &end)) return false;
    uintptr_t cursor = addr;
    while (cursor < end) {
        bool covered = false;
        for (const auto& m : maps) {
            if (cursor >= m.start && cursor < m.end) {
                if ((m.perms & PROT_READ) == 0) return false;
                cursor = m.end < end ? m.end : end;
                covered = true;
                break;
            }
        }
        if (!covered) return false;
    }
    return true;
}

bool validateElfHeaderAt(const std::vector<znn::MapEntry>& maps, uintptr_t hdr_addr,
                         size_t* out_file_span, uintptr_t* out_vaddr_span) {
    if (!isRangeReadableInMaps(maps, hdr_addr, sizeof(ElfW(Ehdr)))) return false;
    ElfW(Ehdr) ehdr{};
    memcpy(&ehdr, reinterpret_cast<const void*>(hdr_addr), sizeof(ehdr));
    constexpr uint8_t kNativeElfClass = (sizeof(void*) == 8) ? ELFCLASS64 : ELFCLASS32;
    if (memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 ||
        ehdr.e_ident[EI_CLASS] != kNativeElfClass ||
        ehdr.e_ident[EI_DATA] != ELFDATA2LSB ||
        ehdr.e_phentsize != sizeof(ElfW(Phdr)) ||
        ehdr.e_phnum == 0 || ehdr.e_phnum > 256) {
        return false;
    }

    const size_t ph_bytes = static_cast<size_t>(ehdr.e_phnum) * sizeof(ElfW(Phdr));
    uintptr_t ph_addr = 0;
    if (__builtin_add_overflow(hdr_addr, static_cast<uintptr_t>(ehdr.e_phoff), &ph_addr) ||
        !isRangeReadableInMaps(maps, ph_addr, ph_bytes)) {
        return false;
    }

    const auto* phdrs = reinterpret_cast<const ElfW(Phdr)*>(ph_addr);
    uintptr_t max_file_end = sizeof(ElfW(Ehdr));
    uintptr_t min_vaddr = UINTPTR_MAX;
    uintptr_t max_vaddr = 0;
    bool has_load = false;
    for (size_t i = 0; i < ehdr.e_phnum; ++i) {
        const auto& ph = phdrs[i];
        if (ph.p_type != PT_LOAD) continue;
        has_load = true;
        uintptr_t fend = 0;
        if (!__builtin_add_overflow(static_cast<uintptr_t>(ph.p_offset),
                                    static_cast<uintptr_t>(ph.p_filesz), &fend) &&
            fend > max_file_end) {
            max_file_end = fend;
        }
        uintptr_t vend = 0;
        if (!__builtin_add_overflow(static_cast<uintptr_t>(ph.p_vaddr),
                                    static_cast<uintptr_t>(ph.p_memsz), &vend)) {
            if (ph.p_vaddr < min_vaddr) min_vaddr = ph.p_vaddr;
            if (vend > max_vaddr) max_vaddr = vend;
        }
    }
    if (!has_load) return false;

    const long raw_pg = sysconf(_SC_PAGESIZE);
    const uintptr_t pg = raw_pg > 0 ? static_cast<uintptr_t>(raw_pg) : 4096u;
    if (max_file_end <= UINTPTR_MAX - (pg - 1)) {
        max_file_end = (max_file_end + pg - 1) & ~(pg - 1);
    }
    if (out_file_span != nullptr) *out_file_span = static_cast<size_t>(max_file_end);
    if (out_vaddr_span != nullptr) {
        *out_vaddr_span = (min_vaddr != UINTPTR_MAX && max_vaddr > min_vaddr)
                              ? (max_vaddr - min_vaddr)
                              : 0;
    }
    return true;
}

bool resolvePltImage(const std::vector<znn::MapEntry>& maps, uintptr_t base, PltImage& out) {
    auto tryHeaderCandidate = [&](uintptr_t hdr_addr) -> bool {
        for (const auto& m : maps) {
            if (m.inode == 0 || (m.perms & PROT_READ) == 0) continue;
            if (hdr_addr < m.start || hdr_addr >= m.end) continue;
            size_t file_span = 0;
            if (!validateElfHeaderAt(maps, hdr_addr, &file_span, nullptr)) return false;
            const uintptr_t hdr_off = m.offset + (hdr_addr - m.start);
            if (file_span > SIZE_MAX - hdr_off) {
                file_span = SIZE_MAX - hdr_off;
            }
            out.dev = m.dev;
            out.inode = m.inode;
            out.header = hdr_addr;
            out.header_offset = hdr_off;
            out.file_span = file_span;
            out.path = m.path;
            return true;
        }
        return false;
    };

    // 1. Prefer dladdr() so both standalone libraries and uncompressed .so inside
    //    APKs resolve straight to their exact ELF header without touching other
    //    members sharing the same APK (dev, inode).
    Dl_info dli{};
    if (dladdr(reinterpret_cast<const void*>(base), &dli) != 0 && dli.dli_fbase != nullptr) {
        if (tryHeaderCandidate(reinterpret_cast<uintptr_t>(dli.dli_fbase))) {
            return true;
        }
    }

    // 2. Caller may have passed the exact ELF header address directly (including
    //    for unlinked/hidden libraries where dladdr() returns 0).
    if (tryHeaderCandidate(base)) {
        return true;
    }

    // 3. Locate the mapping containing `base` and scan backward over same-(dev, inode)
    //    mappings to locate its owning ELF header (handles uncompressed .so in APKs
    //    even when `base` points inside a non-header segment and dladdr() failed).
    size_t hit_idx = maps.size();
    for (size_t i = 0; i < maps.size(); ++i) {
        const auto& m = maps[i];
        if (m.inode == 0) continue;
        if ((base >= m.start && base < m.end) ||
            (m.start >= m.offset && base == m.start - m.offset)) {
            hit_idx = i;
            break;
        }
    }
    if (hit_idx == maps.size()) return false;

    const auto& hit = maps[hit_idx];
    for (size_t i = hit_idx + 1; i > 0; --i) {
        const auto& m = maps[i - 1];
        if (m.dev != hit.dev || m.inode != hit.inode) continue;
        if (m.offset > hit.offset || (m.perms & PROT_READ) == 0) continue;
        size_t file_span = 0;
        uintptr_t vaddr_span = 0;
        if (!validateElfHeaderAt(maps, m.start, &file_span, &vaddr_span)) continue;
        const bool within_file = (hit.offset - m.offset) < file_span;
        const bool within_vaddr = (vaddr_span > 0 && hit.start >= m.start &&
                                   (hit.start - m.start) < vaddr_span);
        if (!within_file && !within_vaddr) continue;
        if (file_span > SIZE_MAX - m.offset) {
            file_span = SIZE_MAX - m.offset;
        }
        out.dev = m.dev;
        out.inode = m.inode;
        out.header = m.start;
        out.header_offset = m.offset;
        out.file_span = file_span;
        out.path = m.path;
        return true;
    }

    // 4. Fallback for offset-0 mappings when header bytes are not readable.
    for (const auto& m : maps) {
        if (m.dev == hit.dev && m.inode == hit.inode && m.offset == 0) {
            out.dev = m.dev;
            out.inode = m.inode;
            out.header = m.start;
            out.header_offset = 0;
            out.file_span = 0;
            out.path = m.path;
            return true;
        }
    }
    out.dev = hit.dev;
    out.inode = hit.inode;
    out.header = hit.start;
    out.header_offset = hit.offset;
    out.file_span = 0;
    out.path = hit.path;
    return true;
}

bool lspltPatchRaw(dev_t dev, ino_t inode, uintptr_t header_offset, size_t file_span,
                   const char* symbol, void* replacement, void** backup_out,
                   bool is_unhook = false) {
    auto maps = scan_map_infos();
    struct ScopedWipeLspltMaps {
        std::vector<lsplt::MapInfo>& v;
        ~ScopedWipeLspltMaps() noexcept { wipe_map_infos(v); }
    } wipe_maps{maps};

    // Verify an exact LSPlt-eligible target exists BEFORE calling RegisterHook()
    // so CommitHook() is guaranteed to consume the pending entry and never leave
    // an unmatched request in g_pending_hooks.
    bool has_target = false;
    for (const auto& m : maps) {
        const bool anon = m.path.empty() || m.path[0] == '[';
        if (!m.is_private || (m.perms & PROT_READ) == 0 || anon) continue;
        if (m.dev == dev && m.inode == inode && m.offset == header_offset) {
            has_target = true;
            break;
        }
    }
    if (!has_target) {
        LOGE("ZN pltHook %s: target (dev=%lu inode=%lu off=0x%zx) not mapped for LSPlt",
             symbol, static_cast<unsigned long>(dev), static_cast<unsigned long>(inode),
             static_cast<size_t>(header_offset));
        return false;
    }

    if (backup_out != nullptr) {
        __atomic_store_n(backup_out, nullptr, __ATOMIC_RELEASE);
    }

    bool registered = false;
    if (header_offset != 0 && file_span > 0) {
        registered = lsplt::RegisterHook(dev, inode, header_offset, file_span, symbol, replacement,
                                         backup_out);
    } else {
        registered = lsplt::RegisterHook(dev, inode, symbol, replacement, backup_out);
    }
    if (!registered) {
        LOGE("ZN pltHook %s: RegisterHook failed", symbol);
        return false;
    }
    if (!lsplt::CommitHook(maps, is_unhook)) {
        LOGE("ZN pltHook %s: CommitHook failed", symbol);
        return false;
    }
    if (backup_out != nullptr) {
        if (__atomic_load_n(backup_out, __ATOMIC_ACQUIRE) == nullptr) {
            LOGE("ZN pltHook %s: symbol not found in PLT", symbol);
            return false;
        }
    }
    return true;
}

#ifndef __riscv
bool yukipltInstall(const PltImage& image, uintptr_t base, const char* symbol,
                    void* got_target, void** orig_out, PltChain& chain) {
    // Mark YukiPLT touched before the first C API entry point because even
    // yukiplt_c_image_containing latches the owning PID inside OperationGuard.
    g_yukiplt_used.store(true, std::memory_order_release);

    yukiplt_c_image yuki_image{};
    yukiplt_c_error err =
        yukiplt_c_image_containing(reinterpret_cast<const void*>(image.header), &yuki_image);
    if (err.code != YUKIPLT_C_SUCCESS && base != 0 && base != image.header) {
        err = yukiplt_c_image_containing(reinterpret_cast<const void*>(base), &yuki_image);
    }
    if (err.code != YUKIPLT_C_SUCCESS) {
        LOGW("ZN pltHook %s: YukiPLT could not resolve image %s (%s), falling back to LSPlt",
             symbol, image.path.c_str(), yukiplt_c_error_name(err.code));
        return false;
    }

    yukiplt_c_handle handle{0};
    err = yukiplt_c_hook_symbol(&yuki_image, symbol, got_target, orig_out, nullptr, &handle,
                                nullptr, 0, nullptr, nullptr);
    auto releaseHandle = [](yukiplt_c_handle& h) {
        if (h.token == 0) return;
        yukiplt_c_unhook(&h, nullptr, 0);
        if (h.token != 0) {
            yukiplt_c_abandon(&h);
            h.token = 0;
        }
    };

    if (err.code != YUKIPLT_C_SUCCESS) {
        releaseHandle(handle);
        if (orig_out != nullptr) {
            __atomic_store_n(orig_out, nullptr, __ATOMIC_RELEASE);
        }
        LOGW("ZN pltHook %s: YukiPLT hook failed for %s (%s, errno=%d), falling back to LSPlt",
             symbol, image.path.c_str(), yukiplt_c_error_name(err.code), err.sys_errno);
        return false;
    }

    void* orig = orig_out != nullptr ? yukiplt_c_load_original(orig_out) : nullptr;
    if (orig == nullptr) {
        LOGW("ZN pltHook %s: YukiPLT returned null original for %s, falling back to LSPlt", symbol,
             image.path.c_str());
        releaseHandle(handle);
        return false;
    }

    chain.backend = PltEngine::kYukiPlt;
    chain.yuki_handle = handle;
    chain.real_orig = orig;
    return true;
}

bool bytehookInstall(const PltImage& image, const char* symbol, void* got_target,
                     void** orig_out, PltChain& chain) {
    if (image.header_offset != 0 || image.path.empty()) {
        // ByteHook matches by pathname without an APK member offset; let LSPlt
        // handle uncompressed .so inside APKs.
        return false;
    }
    if (!bytehookInit()) return false;
    if (orig_out != nullptr) {
        __atomic_store_n(orig_out, nullptr, __ATOMIC_RELEASE);
    }
    auto ctx = std::make_unique<ByteHookCbCtx>();
    ctx->orig_out.store(orig_out, std::memory_order_release);
    const bytehook_stub_t stub =
        bytehook_hook_single(image.path.c_str(), nullptr, symbol, got_target,
                             bytehookHookedCallback, ctx.get());
    // Clear orig_out right after the synchronous hook pass so any future DSO reload
    // callback on the live bh_task_t can never write into a caller stack temporary.
    ctx->orig_out.store(nullptr, std::memory_order_release);
    if (stub == nullptr) {
        LOGW("ZN pltHook %s: bytehook_hook_single failed for %s, falling back to LSPlt",
             symbol, image.path.c_str());
        return false;
    }
    const bool ok = ctx->ok.load(std::memory_order_acquire);
    void* orig = orig_out != nullptr ? __atomic_load_n(orig_out, __ATOMIC_ACQUIRE) : nullptr;
    if (!ok || orig == nullptr) {
        LOGW("ZN pltHook %s: ByteHook failed to patch %s (ok=%d), falling back to LSPlt",
             symbol, image.path.c_str(), ok ? 1 : 0);
        bytehook_unhook(stub);
        if (orig_out != nullptr) {
            __atomic_store_n(orig_out, nullptr, __ATOMIC_RELEASE);
        }
        return false;
    }
    chain.backend = PltEngine::kByteHook;
    chain.bh_stub = stub;
    chain.bh_ctx = std::move(ctx);
    chain.real_orig = orig;
    return true;
}

const char* pltEngineName(PltEngine e) {
    switch (e) {
    case PltEngine::kYukiPlt:
        return "YukiPLT";
    case PltEngine::kByteHook:
        return "ByteHook";
    case PltEngine::kLsplt:
        return "LSPlt";
    }
    return "YukiPLT";
}
#else
const char* pltEngineName(PltEngine e) {
    return e == PltEngine::kLsplt ? "LSPlt" : "LSPlt (riscv64 fallback)";
}
#endif

bool installPltBackend(const PltImage& image, uintptr_t base, const char* symbol,
                       void* got_target, void** orig_out, PltChain& chain) {
#ifndef __riscv
    const PltEngine engine = getPltEngine();
    if (engine == PltEngine::kYukiPlt) {
        if (yukipltInstall(image, base, symbol, got_target, orig_out, chain)) {
            return true;
        }
    } else if (engine == PltEngine::kByteHook) {
        if (bytehookInstall(image, symbol, got_target, orig_out, chain)) {
            return true;
        }
    }
#else
    (void) base;
#endif

    if (lspltPatchRaw(image.dev, image.inode, image.header_offset, image.file_span, symbol,
                      got_target, orig_out)) {
        chain.backend = PltEngine::kLsplt;
        chain.real_orig = __atomic_load_n(orig_out, __ATOMIC_ACQUIRE);
        return true;
    }
    return false;
}

bool uninstallPltBackend(const PltKey& key, PltChain& chain) {
#ifndef __riscv
    if (chain.backend == PltEngine::kYukiPlt && chain.yuki_handle.token != 0) {
        const yukiplt_c_error err = yukiplt_c_unhook(&chain.yuki_handle, nullptr, 0);
        if (err.code == YUKIPLT_C_FORK_CHILD_UNAVAILABLE) {
            LOGW("ZN pltHook %s: yukiplt_c_unhook unavailable in fork child, falling back to LSPlt",
                 key.symbol.c_str());
            if (lspltPatchRaw(key.dev, key.inode, key.header_offset, chain.file_span,
                              key.symbol.c_str(), chain.real_orig, nullptr, /*is_unhook=*/true)) {
                chain.yuki_handle.token = 0;
                chain.backend = PltEngine::kLsplt;
                return true;
            }
            return false;
        }
        if (err.code != YUKIPLT_C_SUCCESS && err.code != YUKIPLT_C_IMAGE_INVALIDATED) {
            LOGE("ZN pltHook %s: yukiplt_c_unhook failed: %s (errno=%d)", key.symbol.c_str(),
                 yukiplt_c_error_name(err.code), err.sys_errno);
            return false;
        }
        chain.yuki_handle.token = 0;
        return true;
    }
    if (chain.backend == PltEngine::kByteHook && chain.bh_stub != nullptr) {
        if (bytehook_unhook(chain.bh_stub) != 0) {
            LOGE("ZN pltHook %s: bytehook_unhook failed", key.symbol.c_str());
            return false;
        }
        chain.bh_stub = nullptr;
        chain.bh_ctx.reset();
        return true;
    }
#endif
    return lspltPatchRaw(key.dev, key.inode, key.header_offset, chain.file_span,
                         key.symbol.c_str(), chain.real_orig, nullptr, /*is_unhook=*/true);
}

void trimYukiStorageIfIdleLocked() {
#ifndef __riscv
    for (const auto& [_, remaining] : g_plt_chains) {
        if (remaining.backend == PltEngine::kYukiPlt) {
            return;
        }
    }
    yukiplt_c_trim_idle_storage();
#endif
}

// Retargets the active GOT slot to `new_got_target` while keeping the owning backend
// consistent. For YukiPLT, uses atomic in-place yukiplt_c_rebind() so concurrent
// threads never observe a transient unhook->rehook window. For ByteHook, unhooking
// first releases the per-symbol switch entry cleanly before reinstalling.
bool retargetPltBackendLocked(const PltImage& image, uintptr_t base, const char* symbol,
                              void* new_got_target, void** prev_got_out, PltChain& chain) {
    (void)base;
#ifndef __riscv
    void* prev_handler = chain.nodes.front().handler;
    if (chain.backend == PltEngine::kYukiPlt && chain.yuki_handle.token != 0) {
        const yukiplt_c_error err = yukiplt_c_rebind(&chain.yuki_handle, new_got_target, nullptr,
                                                     nullptr, 0, nullptr);
        if (err.code == YUKIPLT_C_SUCCESS) {
            if (prev_got_out != nullptr) *prev_got_out = prev_handler;
            return true;
        }
        LOGE("ZN pltHook %s: yukiplt_c_rebind failed: %s (errno=%d)", symbol,
             yukiplt_c_error_name(err.code), err.sys_errno);
        // Leave chain.yuki_handle intact (kInstalled with prev_handler still active,
        // or kIndeterminate for later recovery on uninstallPltBackend()); do not zero
        // the token and do not fall back to lspltPatchRaw.
        return false;
    }

    if (chain.backend == PltEngine::kByteHook && chain.bh_stub != nullptr) {
        if (bytehook_unhook(chain.bh_stub) != 0) {
            LOGE("ZN pltHook %s: bytehook_unhook before retarget failed", symbol);
            return false;
        }
        chain.bh_stub = nullptr;
        chain.bh_ctx.reset();

        PltChain reinstalled;
        void* rehook_orig = nullptr;
        if (bytehookInstall(image, symbol, new_got_target, &rehook_orig, reinstalled)) {
            chain.backend = PltEngine::kByteHook;
            chain.bh_stub = reinstalled.bh_stub;
            chain.bh_ctx = std::move(reinstalled.bh_ctx);
            if (prev_got_out != nullptr) *prev_got_out = prev_handler;
            return true;
        }

        void* lsplt_prev = nullptr;
        if (lspltPatchRaw(image.dev, image.inode, image.header_offset, image.file_span, symbol,
                          new_got_target, &lsplt_prev)) {
            chain.backend = PltEngine::kLsplt;
            if (prev_got_out != nullptr) *prev_got_out = prev_handler;
            return true;
        }

        // Best-effort rollback so the existing first hook remains active on error.
        rehook_orig = nullptr;
        if (bytehookInstall(image, symbol, prev_handler, &rehook_orig, reinstalled)) {
            chain.bh_stub = reinstalled.bh_stub;
            chain.bh_ctx = std::move(reinstalled.bh_ctx);
        } else if (lspltPatchRaw(image.dev, image.inode, image.header_offset, image.file_span,
                                 symbol, prev_handler, &lsplt_prev)) {
            chain.backend = PltEngine::kLsplt;
        } else {
            // Original ByteHook stub was already unhooked; clear dead state cleanly.
            chain.bh_stub = nullptr;
            chain.bh_ctx.reset();
            chain.backend = PltEngine::kLsplt;
            LOGE("ZN pltHook %s: retarget and rollback both failed; cleared dead ByteHook stub",
                 symbol);
        }
        return false;
    }
#else
    (void) chain;
#endif
    void* patched_prev = nullptr;
    if (!lspltPatchRaw(image.dev, image.inode, image.header_offset, image.file_span, symbol,
                       new_got_target, &patched_prev)) {
        return false;
    }
    if (prev_got_out != nullptr) *prev_got_out = patched_prev;
    return true;
}

}  // namespace

void setPltEngine(PltEngine e) {
    g_plt_engine.store(e, std::memory_order_release);
    g_plt_engine_initialized.store(true, std::memory_order_release);
}

size_t getStubSlabCount() {
    return StubPool::slabCount();
}

void forEachStubSlab(void (*fn)(uintptr_t code_base, size_t size, void* arg), void* arg) {
    StubPool::forEachSlab(fn, arg);
}

void initPltEngineFromConfig() {
    g_plt_engine_initialized.store(true, std::memory_order_release);
    PltEngine selected = PltEngine::kYukiPlt;
    int override_engine = 0;
    if (get_plt_engine_override(&override_engine)) {
        // Config bits come from the root ptracer; no work-directory file access needed.
        if (override_engine == 2) {
            selected = PltEngine::kLsplt;
        } else if (override_engine == 1) {
            selected = PltEngine::kByteHook;
        }
    } else {
        char engine_val[32] = {};
        if (read_config_value("plt_engine", engine_val, sizeof(engine_val))) {
            if (strcmp(engine_val, "lsplt") == 0) {
                selected = PltEngine::kLsplt;
            } else if (strcmp(engine_val, "bytehook") == 0) {
                selected = PltEngine::kByteHook;
            } else if (strcmp(engine_val, "yukiplt") == 0) {
                selected = PltEngine::kYukiPlt;
            }
        }
    }
    g_plt_engine.store(selected, std::memory_order_release);
    LOGI("ZN hook: selected PLT engine: %s", pltEngineName(selected));
}

PltEngine getPltEngine() {
    if (!g_plt_engine_initialized.load(std::memory_order_acquire)) {
        initPltEngineFromConfig();
    }
    return g_plt_engine.load(std::memory_order_acquire);
}

#ifndef __riscv
// Protected by pltMutex(), held continuously from prepareFork() through afterFork*().
bool g_fork_yuki_prepared = false;
bool g_yuki_atfork_armed = false;

void yukiAtForkPrepare() {
    g_yuki_atfork_armed = prepareFork();
}

void yukiAtForkParent() {
    if (g_yuki_atfork_armed) {
        g_yuki_atfork_armed = false;
        afterForkParent();
    }
}

void yukiAtForkChild() {
    if (g_yuki_atfork_armed) {
        g_yuki_atfork_armed = false;
        afterForkChild();
    }
}

void registerYukiAtForkIfNeeded() {
    if (!g_yukiplt_used.load(std::memory_order_acquire) ||
        g_yukiplt_atfork_registered.load(std::memory_order_acquire)) {
        return;
    }
    std::call_once(g_yukiplt_atfork_once, [] {
        pthread_atfork(yukiAtForkPrepare, yukiAtForkParent, yukiAtForkChild);
        g_yukiplt_atfork_registered.store(true, std::memory_order_release);
    });
}
#endif

// Re-entrancy guard: tracks the TID currently holding the fork lock hierarchy so
// nested fork handlers (e.g. libandroid_runtime.so:fork() calling prepareFork()
// followed by libc fork() invoking pthread_atfork handlers on the same thread) do
// not self-deadlock while concurrent threads still synchronize on pltMutex().
std::atomic<pid_t> g_fork_lock_owner{0};

// Lock hierarchy (strictly preserved across all call paths and clean.cpp):
//   pltMutex() -> inlineMutex() -> StubPool::mutex() -> yukiplt_c_prepare_fork()
//                                  (and StubPool::mutex() -> CfiGranuleRefTable::lock)
bool prepareFork() {
    const pid_t tid = static_cast<pid_t>(syscall(__NR_gettid));
    if (g_fork_lock_owner.load(std::memory_order_acquire) == tid) {
        return false;
    }
    pltMutex().lock();
    inlineMutex().lock();
    StubPool::mutex().lock();
    g_fork_lock_owner.store(tid, std::memory_order_release);
#ifndef __riscv
    g_fork_yuki_prepared = false;
    if (g_yukiplt_used.load(std::memory_order_acquire)) {
        const yukiplt_c_error err = yukiplt_c_prepare_fork();
        if (err.code != YUKIPLT_C_SUCCESS) {
            LOGW("ZN hook: yukiplt_c_prepare_fork failed: %s (errno=%d)",
                 yukiplt_c_error_name(err.code), err.sys_errno);
        } else {
            g_fork_yuki_prepared = true;
        }
    }
#endif
    return true;
}

void afterForkParent() {
#ifndef __riscv
    if (g_fork_yuki_prepared) {
        g_fork_yuki_prepared = false;
        yukiplt_c_after_fork_parent();
    }
#endif
    g_fork_lock_owner.store(0, std::memory_order_release);
    StubPool::mutex().unlock();
    inlineMutex().unlock();
    pltMutex().unlock();
}

void afterForkChild() {
#ifndef __riscv
    if (g_fork_yuki_prepared) {
        g_fork_yuki_prepared = false;
        yukiplt_c_after_fork_child();
    }
#endif
    g_fork_lock_owner.store(0, std::memory_order_release);
    StubPool::mutex().unlock();
    inlineMutex().unlock();
    pltMutex().unlock();
}

bool hasActiveHooks() {
#ifndef __riscv
    // Once bytehook_init() is attempted, ByteHook installs process-global signal
    // handlers (bytesig_handler for SIGSEGV/SIGBUS inside libzygisk.so .text) even
    // if bh_cfi_disable_slowpath() later fails; unmapping libzygisk.so afterwards
    // would leave dangling global handlers.
    if (g_bytehook_attempted.load(std::memory_order_acquire) || g_bytehook_init_result == 0) {
        return true;
    }
#endif
    if (std::mutex* m = tryGetHeapMutex(g_inline_mutex_ptr)) {
        std::lock_guard<std::mutex> lk(*m);
        if (!g_inline_chains.empty() || !g_direct_inline_targets.empty()) return true;
    }
    if (std::mutex* m = tryGetHeapMutex(g_plt_mutex_ptr)) {
        std::lock_guard<std::mutex> lk(*m);
        if (!g_plt_chains.empty()) return true;
    }
    return false;
}

void trimIdleStorage() {
#ifndef __riscv
    if (!g_yukiplt_used.load(std::memory_order_acquire)) return;
    std::mutex* m = tryGetHeapMutex(g_plt_mutex_ptr);
    if (m == nullptr) {
        yukiplt_c_trim_idle_storage();
        return;
    }
    std::lock_guard<std::mutex> lk(*m);
    trimYukiStorageIfIdleLocked();
#endif
}

void withHookLocksHeld(void (*fn)(void* arg), void* arg) {
    if (fn == nullptr) return;
    std::lock_guard<std::mutex> plt_lk(pltMutex());
    std::lock_guard<std::mutex> inline_lk(inlineMutex());
    std::lock_guard<std::mutex> stub_lk(StubPool::mutex());
    fn(arg);
}

bool inlineHook(void* target, void* addr, void** original, void* caller_addr) {
    if (!target || !addr) return false;
    if (original != nullptr &&
        (reinterpret_cast<uintptr_t>(original) % alignof(void*)) != 0) {
        LOGE("ZN inlineHook %p: misaligned original pointer %p", target,
             static_cast<const void*>(original));
        return false;
    }

    const uintptr_t key = normalizeTargetKey(target);
    std::lock_guard<std::mutex> lk(inlineMutex());

    auto it = g_inline_chains.find(key);
    if (it != g_inline_chains.end()) {
        InlineChain& chain = it->second;
        if (addr == chain.head_slot.code || addr == chain.raw_target) {
            LOGW("ZN inlineHook %p: rejecting recursive handler %p", target, addr);
            return false;
        }
        for (const auto& node : chain.nodes) {
            if (node.handler == addr) {
                LOGW("ZN inlineHook %p: handler %p is already in hook chain", target, addr);
                return false;
            }
        }

        void* prev_head = __atomic_load_n(chain.head_slot.data, __ATOMIC_ACQUIRE);
        StubSlot next_slot = StubPool::alloc(prev_head);
        if (!next_slot) {
            LOGE("ZN inlineHook %p: failed to allocate chain slot", target);
            return false;
        }

        // Publish *original before switching the head so a concurrent thread entering
        // `addr` immediately observes a valid trampoline to the previous hook.
        if (original != nullptr) {
            __atomic_store_n(original, next_slot.code, __ATOMIC_RELEASE);
        }
        chain.nodes.push_front(InlineNode{addr, next_slot, caller_addr});
        __atomic_store_n(chain.head_slot.data, addr, __ATOMIC_RELEASE);

        LOGI("ZN inlineHook %p: chained handler %p (depth=%zu)", target, addr, chain.nodes.size());
        return true;
    }

    // First hook on this target address: install a single Dobby/rv64hook detour to head_slot.
    StubSlot head_slot = StubPool::alloc(addr);
    StubSlot next_slot = StubPool::alloc(nullptr);
    if (!head_slot || !next_slot) {
        LOGW("ZN inlineHook %p: stub pool unavailable, falling back to direct hook", target);
#ifndef __riscv
        g_dobby_patch_ok = true;
        bool direct_ok = false;
        {
            ScopedDobbyPageProtGuard prot_guard(target);
            direct_ok = DobbyHook(target, reinterpret_cast<dobby_dummy_func_t>(addr),
                                  reinterpret_cast<dobby_dummy_func_t*>(original)) == RT_SUCCESS;
        }
        if (direct_ok && !g_dobby_patch_ok) {
            g_skip_dobby_patch = true;
            DobbyDestroy(target);
            g_skip_dobby_patch = false;
            if (original != nullptr) *original = nullptr;
            return false;
        }
#else
        const bool direct_ok =
            DobbyHook(target, reinterpret_cast<dobby_dummy_func_t>(addr),
                      reinterpret_cast<dobby_dummy_func_t*>(original)) == RT_SUCCESS;
#endif
        if (direct_ok) {
            g_direct_inline_targets.insert(key);
        }
        return direct_ok;
    }

    // Pre-publish *original and let Dobby write the relocated trampoline directly into
    // *next_slot.data BEFORE routing->Commit() patches `target`.
    if (original != nullptr) {
        __atomic_store_n(original, next_slot.code, __ATOMIC_RELEASE);
    }
#ifndef __riscv
    g_dobby_patch_ok = true;
    int hook_rc = RT_FAILED;
    {
        ScopedDobbyPageProtGuard prot_guard(target);
        hook_rc = DobbyHook(target, reinterpret_cast<dobby_dummy_func_t>(head_slot.code),
                            reinterpret_cast<dobby_dummy_func_t*>(next_slot.data));
    }
    if (hook_rc == RT_SUCCESS && !g_dobby_patch_ok) {
        g_skip_dobby_patch = true;
        DobbyDestroy(target);
        g_skip_dobby_patch = false;
        if (original != nullptr) *original = nullptr;
        LOGE("ZN inlineHook %p: code patch failed (execmem/execmod denied)", target);
        return false;
    }
#else
    const int hook_rc = DobbyHook(target, reinterpret_cast<dobby_dummy_func_t>(head_slot.code),
                                  reinterpret_cast<dobby_dummy_func_t*>(next_slot.data));
#endif
    if (hook_rc != RT_SUCCESS) {
        if (original != nullptr) *original = nullptr;
        LOGE("ZN inlineHook %p: underlying inline hook failed", target);
        return false;
    }

    void* real_orig = __atomic_load_n(next_slot.data, __ATOMIC_ACQUIRE);
    InlineChain chain;
    chain.raw_target = target;
    chain.real_orig = real_orig;
    chain.head_slot = head_slot;
    chain.nodes.push_front(InlineNode{addr, next_slot, caller_addr});
    g_inline_chains.emplace(key, std::move(chain));

    LOGI("ZN inlineHook %p: installed chain head %p (real_orig=%p)", target, addr, real_orig);
    return true;
}

bool inlineUnhook(void* target, void* caller_addr) {
    if (!target) return false;

    const uintptr_t key = normalizeTargetKey(target);
    std::lock_guard<std::mutex> lk(inlineMutex());

    auto destroyTarget = [&](void* raw_target) -> bool {
#ifndef __riscv
        g_unhook_cow_ctx = {true, key};
        g_dobby_patch_ok = true;
        const bool rc_ok = DobbyDestroy(raw_target) == RT_SUCCESS;
        g_unhook_cow_ctx = {};
        return rc_ok && g_dobby_patch_ok;
#else
        const bool ok = DobbyDestroy(raw_target) == RT_SUCCESS;
        if (ok && raw_target != nullptr) {
            constexpr size_t kMaxRv64PrologueBytes = 32;
            const long raw_pg = sysconf(_SC_PAGESIZE);
            const size_t pg = raw_pg > 0 ? static_cast<size_t>(raw_pg) : 4096;
            const uintptr_t start_addr = reinterpret_cast<uintptr_t>(raw_target);
            const uintptr_t patch_start_page = start_addr & ~(pg - 1);
            const uintptr_t patch_end_page =
                ((start_addr + kMaxRv64PrologueBytes - 1) & ~(pg - 1)) + pg;
            if (canDiscardCodeCowPagesLocked(patch_start_page, patch_end_page, key)) {
                if (madvise(reinterpret_cast<void*>(patch_start_page),
                            patch_end_page - patch_start_page, MADV_DONTNEED) == 0) {
                    __builtin___clear_cache(
                        reinterpret_cast<char*>(start_addr),
                        reinterpret_cast<char*>(start_addr + kMaxRv64PrologueBytes));
                    LOGV("ZN inlineUnhook: discarded COW pages [%p, %p) via MADV_DONTNEED",
                         reinterpret_cast<void*>(patch_start_page),
                         reinterpret_cast<void*>(patch_end_page));
                }
            }
        }
        return ok;
#endif
    };

    auto it = g_inline_chains.find(key);
    if (it == g_inline_chains.end()) {
        const bool ok = destroyTarget(target);
        if (ok) {
            g_direct_inline_targets.erase(key);
        }
        return ok;
    }

    InlineChain& chain = it->second;
    if (chain.nodes.empty()) {
        void* raw_target = chain.raw_target ? chain.raw_target : target;
        const bool ok = destroyTarget(raw_target);
        if (ok) {
            g_inline_chains.erase(it);
        }
        return ok;
    }

    size_t remove_idx = 0;
    if (caller_addr != nullptr) {
        auto maps = znn::parseMaps("self");
        ScopedWipeMapEntries wipe_maps{maps};
        const DsoIdentity caller_dso = identifyDso(caller_addr, &maps);
        if (caller_dso.valid()) {
            remove_idx = chain.nodes.size();
            for (size_t i = 0; i < chain.nodes.size(); ++i) {
                if (identifyDso(chain.nodes[i].handler, &maps) == caller_dso ||
                    (chain.nodes[i].installer_caller != nullptr &&
                     identifyDso(chain.nodes[i].installer_caller, &maps) == caller_dso)) {
                    remove_idx = i;
                    break;
                }
            }
            if (remove_idx == chain.nodes.size()) {
                LOGW("ZN inlineUnhook %p: caller %p does not own any hook in chain", target,
                     caller_addr);
                return false;
            }
        }
    }

    void* next_target = __atomic_load_n(chain.nodes[remove_idx].next_slot.data, __ATOMIC_ACQUIRE);
    if (chain.nodes.size() == 1) {
        // Point head_slot at the relocated trampoline first while raw_target still
        // holds the detour branch, then restore raw_target's prologue.
        __atomic_store_n(chain.head_slot.data, chain.real_orig, __ATOMIC_RELEASE);
        void* raw_target = chain.raw_target;
        StubSlot head_slot = chain.head_slot;
        StubSlot last_next_slot = chain.nodes[0].next_slot;
        const bool ok = destroyTarget(raw_target);
        if (ok) {
            // Once raw_target's original instructions are back in place, route any
            // late callers holding the stub trampolines straight to raw_target.
            __atomic_store_n(head_slot.data, raw_target, __ATOMIC_RELEASE);
            if (last_next_slot) {
                __atomic_store_n(last_next_slot.data, raw_target, __ATOMIC_RELEASE);
            }
            g_inline_chains.erase(it);
        } else {
            // Retain the chain entry (with empty nodes) so hasActiveHooks() remains true
            // while the detour/stub stays live and a future inlineUnhook() can retry.
            chain.nodes.clear();
            LOGW("ZN inlineUnhook %p: prologue restore failed; keeping stub bypassed to %p",
                 target, head_slot.data ? *head_slot.data : nullptr);
        }
        LOGI("ZN inlineUnhook %p: removed last hook (destroy=%d)", target, ok ? 1 : 0);
        return ok;
    }

    if (remove_idx == 0) {
        __atomic_store_n(chain.head_slot.data, next_target, __ATOMIC_RELEASE);
    } else {
        __atomic_store_n(chain.nodes[remove_idx - 1].next_slot.data, next_target, __ATOMIC_RELEASE);
    }
    void* removed_handler = chain.nodes[remove_idx].handler;
    chain.nodes.erase(chain.nodes.begin() + static_cast<std::ptrdiff_t>(remove_idx));
    LOGI("ZN inlineUnhook %p: unlinked handler %p (remaining=%zu)", target, removed_handler,
         chain.nodes.size());
    return true;
}

bool pltHook(void* base, const char* symbol, void* hook, void** original) {
    if (!base || !symbol || !hook) return false;
    if (original != nullptr &&
        (reinterpret_cast<uintptr_t>(original) % alignof(void*)) != 0) {
        LOGE("ZN pltHook %s: misaligned original pointer %p", symbol,
             static_cast<const void*>(original));
        return false;
    }

    const uintptr_t b = reinterpret_cast<uintptr_t>(base);
    PltImage image;
    struct ScopedWipeImagePath {
        std::string& p;
        ~ScopedWipeImagePath() noexcept { wipe_buffer(p); }
    } wipe_image_path{image.path};
    {
        auto maps = znn::parseMaps("self");
        ScopedWipeMapEntries wipe_maps{maps};
        if (!resolvePltImage(maps, b, image)) {
            LOGE("ZN pltHook %s: base %p not found in maps", symbol, base);
            return false;
        }
    }

    const PltKey key{image.dev, image.inode, image.header_offset, image.header,
                     std::string(symbol)};
    LOGI("ZN pltHook base=%p symbol=%s (path=%s, off=0x%zx)", base, symbol, image.path.c_str(),
         static_cast<size_t>(image.header_offset));

#ifndef __riscv
    // Register one-time pthread_atfork AFTER pltMutex() unlocks so we never invert
    // lock order against Bionic's internal atfork_list lock during a concurrent fork().
    struct ScopedYukiAtForkRegister {
        ~ScopedYukiAtForkRegister() { registerYukiAtForkIfNeeded(); }
    } register_yuki_atfork;
#endif

    std::lock_guard<std::mutex> lk(pltMutex());

    auto it = g_plt_chains.find(key);
    if (it != g_plt_chains.end()) {
        PltChain& chain = it->second;

        // 1. Check whether this call is an unhook request (hook == previously returned *original).
        for (size_t i = 0; i < chain.nodes.size(); ++i) {
            const bool matched_stub =
                chain.uses_stub && chain.nodes[i].next_slot && chain.nodes[i].next_slot.code == hook;
            const bool matched_direct =
                !chain.nodes[i].next_slot && chain.nodes[i].direct_prev == hook;
            const bool matched_single_orig =
                chain.nodes.size() == 1 && hook == chain.real_orig;
            if (!matched_stub && !matched_direct && !matched_single_orig) continue;

            if (chain.nodes.size() == 1) {
                if (chain.uses_stub) {
                    __atomic_store_n(chain.head_slot.data, chain.real_orig, __ATOMIC_RELEASE);
                }
                const bool was_yuki = (chain.backend == PltEngine::kYukiPlt);
                const bool ok = uninstallPltBackend(key, chain);
                if (!ok) {
                    if (chain.uses_stub) {
                        __atomic_store_n(chain.head_slot.data, chain.nodes[0].handler,
                                         __ATOMIC_RELEASE);
                    }
                    LOGW("ZN pltHook %s: backend uninstall failed; retaining chain tracking",
                         symbol);
                    return false;
                }
                void* orig = chain.real_orig;
                g_plt_chains.erase(it);
                if (was_yuki) {
                    trimYukiStorageIfIdleLocked();
                }
                if (original != nullptr) *original = orig;
                return true;
            }

            if (chain.uses_stub) {
                void* next_target =
                    chain.nodes[i].next_slot
                        ? __atomic_load_n(chain.nodes[i].next_slot.data, __ATOMIC_ACQUIRE)
                        : chain.nodes[i].direct_prev;
                if (i == 0) {
                    __atomic_store_n(chain.head_slot.data, next_target, __ATOMIC_RELEASE);
                } else {
                    __atomic_store_n(chain.nodes[i - 1].next_slot.data, next_target,
                                     __ATOMIC_RELEASE);
                }
                chain.nodes.erase(chain.nodes.begin() + static_cast<std::ptrdiff_t>(i));
                if (original != nullptr) *original = chain.real_orig;
                LOGI("ZN pltHook %s: unlinked handler from chain (remaining=%zu)", symbol,
                     chain.nodes.size());
                return true;
            } else {
                // Direct GOT mode (no execmem): only safe to pop head without rewriting
                // other modules' saved direct function pointers.
                if (i == 0) {
                    void* restore_to = chain.nodes[0].direct_prev;
                    if (!retargetPltBackendLocked(image, b, symbol, restore_to, nullptr, chain)) {
                        return false;
                    }
                    chain.nodes.pop_front();
                    if (original != nullptr) *original = restore_to;
                    return true;
                }
                LOGW("ZN pltHook %s: cannot out-of-order unhook in no-execmem mode", symbol);
                return false;
            }
        }

        // 2. New module hooking the same (dev, inode, header_offset, header, symbol).
        if (chain.uses_stub && hook == chain.head_slot.code) {
            LOGW("ZN pltHook %s: rejecting recursive handler %p", symbol, hook);
            return false;
        }
        for (const auto& node : chain.nodes) {
            if (node.handler == hook) {
                LOGW("ZN pltHook %s: handler %p is already in hook chain", symbol, hook);
                return false;
            }
        }

        if (chain.uses_stub) {
            void* prev_head = __atomic_load_n(chain.head_slot.data, __ATOMIC_ACQUIRE);
            StubSlot next_slot = StubPool::alloc(prev_head);
            if (!next_slot) {
                LOGE("ZN pltHook %s: failed to allocate chain slot", symbol);
                return false;
            }
            if (original != nullptr) {
                __atomic_store_n(original, next_slot.code, __ATOMIC_RELEASE);
            }
            chain.nodes.push_front(PltNode{hook, next_slot, nullptr});
            __atomic_store_n(chain.head_slot.data, hook, __ATOMIC_RELEASE);
            LOGI("ZN pltHook %s: chained handler %p (depth=%zu)", symbol, hook, chain.nodes.size());
            return true;
        }

        // Lazy StubPool upgrade on the 2nd hook: the 1st module keeps its direct
        // `real_orig` pointer (zero stub pages for single-module hooks), while a
        // newly allocated stub chain head + M2 next_slot enables arbitrary
        // out-of-order unhooking across all modules in the chain.
        if (chain.nodes.size() == 1) {
            void* first_handler = chain.nodes.front().handler;
            StubSlot head_slot = StubPool::alloc(hook);
            StubSlot next_slot = head_slot ? StubPool::alloc(first_handler) : StubSlot{};
            if (head_slot && next_slot) {
                void* saved_orig_out = (original != nullptr) ? *original : nullptr;
                if (original != nullptr) {
                    __atomic_store_n(original, next_slot.code, __ATOMIC_RELEASE);
                }
                if (!retargetPltBackendLocked(image, b, symbol, head_slot.code, nullptr, chain)) {
                    if (original != nullptr) {
                        __atomic_store_n(original, saved_orig_out, __ATOMIC_RELEASE);
                    }
                    return false;
                }
                chain.uses_stub = true;
                chain.head_slot = head_slot;
                chain.nodes.push_front(PltNode{hook, next_slot, nullptr});
                LOGI("ZN pltHook %s: upgraded direct hook to stub chain for %p (depth=%zu)",
                     symbol, hook, chain.nodes.size());
                return true;
            }
            LOGW("ZN pltHook %s: stub pool unavailable, falling back to direct GOT chain", symbol);
        }

        // No-execmem fallback: directly chain GOT (LIFO unhook only).
        // Pre-publish *original BEFORE patching GOT so a concurrent caller entering
        // `hook` immediately observes the previous handler rather than null/stale.
        void* expected_prev = chain.nodes.front().handler;
        void* saved_orig_out = (original != nullptr) ? *original : nullptr;
        if (original != nullptr) {
            __atomic_store_n(original, expected_prev, __ATOMIC_RELEASE);
        }
        void* prev_got = nullptr;
        if (!retargetPltBackendLocked(image, b, symbol, hook, &prev_got, chain)) {
            if (original != nullptr) {
                __atomic_store_n(original, saved_orig_out, __ATOMIC_RELEASE);
            }
            return false;
        }
        void* actual_prev = prev_got != nullptr ? prev_got : expected_prev;
        if (original != nullptr && actual_prev != expected_prev) {
            __atomic_store_n(original, actual_prev, __ATOMIC_RELEASE);
        }
        chain.nodes.push_front(PltNode{hook, {}, actual_prev});
        LOGI("ZN pltHook %s: direct-chained handler %p (depth=%zu)", symbol, hook,
             chain.nodes.size());
        return true;
    }

    // First hook for this (dev, inode, header_offset, header, symbol): patch GOT directly
    // without touching StubPool so single-module PLT hooks allocate zero RX/RW stub pages
    // and incur no extra indirect branch. A second hook on the same key lazily upgrades above.
    PltChain chain;
    chain.file_span = image.file_span;
    void* direct_orig = nullptr;
    void** orig_slot = (original != nullptr) ? original : &direct_orig;
    __atomic_store_n(orig_slot, nullptr, __ATOMIC_RELEASE);
    if (!installPltBackend(image, b, symbol, hook, orig_slot, chain)) {
        return false;
    }
    void* real_orig = chain.real_orig;
    chain.uses_stub = false;
    chain.nodes.push_front(PltNode{hook, {}, real_orig});
    g_plt_chains.emplace(key, std::move(chain));
    LOGI("ZN pltHook %s: installed direct hook %p (real_orig=%p)", symbol, hook, real_orig);
    return true;
}

}  // namespace zn::hook
