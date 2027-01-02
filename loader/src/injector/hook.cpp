#include <android/api-level.h>
#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <elf.h>
#include <initializer_list>
#include <link.h>
#include <pthread.h>
#include <sched.h>
#include <strings.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <sys/system_properties.h>
#include <unistd.h>
#include <unwind.h>

#ifndef PROT_BTI
#define PROT_BTI 0x10
#endif
#ifndef HWCAP2_BTI
#define HWCAP2_BTI (1UL << 17)
#endif
#include <array>
#include <atomic>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <lsplt.hpp>

#include "android_util.hpp"
#include "daemon.hpp"
#include "elf_util.h"
#include "logging.hpp"
#include "maps_parse.hpp"
#include "misc.hpp"
#include "module.hpp"
#include "module_loader.hpp"
#include "obfuscated_string.hpp"
#include "zn_hook.hpp"
#include "zn_loader.hpp"
#include "zygisk.hpp"

using namespace std;

std::vector<lsplt::MapInfo> scan_map_infos() {
    auto entries = znn::parseMaps("self");
    std::vector<lsplt::MapInfo> result;
    result.reserve(entries.size());
    for (auto &e : entries) {
        result.push_back(lsplt::MapInfo{e.start, e.end, e.perms, e.is_private, e.offset, e.dev, e.inode, std::move(e.path)});
    }
    return result;
}

void wipe_map_infos(std::vector<lsplt::MapInfo> &maps) noexcept {
    for (auto &m : maps) {
        wipe_buffer(m.path);
    }
    maps.clear();
    maps.shrink_to_fit();
}

// Reads /proc/self/maps using stack-only buffers (including a stack stdio buffer via
// setvbuf) and retains only entries matching `path_suffixes` plus their immediate
// writable anonymous continuations (e.g. [anon:.bss]). Non-target paths such as
// libzygisk.so never enter [anon:libc_malloc].
std::vector<lsplt::MapInfo>
scan_target_map_infos(std::initializer_list<std::string_view> path_suffixes) {
    std::vector<lsplt::MapInfo> result;
    std::array<char, 4096> io_buf{};
    ScopedWipe wipe_io(io_buf);
    FILE *f = fopen("/proc/self/maps", "re");
    if (!f) return result;
    setvbuf(f, io_buf.data(), _IOFBF, io_buf.size());

    std::array<char, 1024> line{};
    ScopedWipe wipe_line(line);
    std::array<char, 512> mpath{};
    ScopedWipe wipe_mpath(mpath);

    uintptr_t cont_end = 0;
    while (fgets(line.data(), static_cast<int>(line.size()), f) != nullptr) {
        if (strchr(line.data(), '\n') == nullptr) {
            int ch = 0;
            while ((ch = fgetc(f)) != '\n' && ch != EOF) {
            }
        }
        maps_parse::Fields fields{};
        char perms[8] = {};
        const int n = maps_parse::parse_line(line.data(), fields, perms, mpath.data());
        const uintptr_t start = fields.start, end = fields.end, offset = fields.offset;
        const unsigned int devmaj = fields.dev_major, devmin = fields.dev_minor;
        const uint64_t inode = fields.inode;
        if (n < 7) {
            cont_end = 0;
            continue;
        }
        const bool is_private = (perms[3] == 'p');
        uint8_t prot = 0;
        if (perms[0] == 'r') prot |= PROT_READ;
        if (perms[1] == 'w') prot |= PROT_WRITE;
        if (perms[2] == 'x') prot |= PROT_EXEC;
        if (!is_private || !(prot & PROT_READ)) {
            cont_end = 0;
            continue;
        }
        std::string_view path_sv = (n >= 8) ? std::string_view(mpath.data()) : std::string_view{};
        const bool is_anon = path_sv.empty() || path_sv[0] == '[';
        if (is_anon) {
            if (cont_end != 0 && (prot & PROT_WRITE) && start == cont_end) {
                result.push_back(lsplt::MapInfo{start, end, prot, is_private, offset,
                                                static_cast<dev_t>(makedev(devmaj, devmin)),
                                                static_cast<ino_t>(inode), std::string(path_sv)});
                cont_end = end;
            } else {
                cont_end = 0;
            }
            continue;
        }
        bool matched = false;
        for (const auto suffix : path_suffixes) {
            if (path_sv.ends_with(suffix)) {
                matched = true;
                break;
            }
        }
        if (matched) {
            result.push_back(lsplt::MapInfo{start, end, prot, is_private, offset,
                                            static_cast<dev_t>(makedev(devmaj, devmin)),
                                            static_cast<ino_t>(inode), std::string(path_sv)});
            cont_end = (prot & PROT_WRITE) ? end : 0;
        } else {
            cont_end = 0;
        }
    }
    fclose(f);
    return result;
}

// Zero-heap-allocation lookup for the readable private [anon:stack_and_tls:main] VMA.
bool find_main_stack_bounds(uintptr_t *out_start, uintptr_t *out_end) {
    if (out_start == nullptr || out_end == nullptr) return false;
    *out_start = 0;
    *out_end = 0;

    std::array<char, 4096> io_buf{};
    ScopedWipe wipe_io(io_buf);
    FILE *f = fopen("/proc/self/maps", "re");
    if (!f) return false;
    setvbuf(f, io_buf.data(), _IOFBF, io_buf.size());

    std::array<char, 1024> line{};
    ScopedWipe wipe_line(line);
    std::array<char, 512> mpath{};
    ScopedWipe wipe_mpath(mpath);

    bool found = false;
    while (fgets(line.data(), static_cast<int>(line.size()), f) != nullptr) {
        if (strchr(line.data(), '\n') == nullptr) {
            int ch = 0;
            while ((ch = fgetc(f)) != '\n' && ch != EOF) {
            }
        }
        maps_parse::Fields fields{};
        char perms[8] = {};
        const int n = maps_parse::parse_line(line.data(), fields, perms, mpath.data());
        const uintptr_t start = fields.start, end = fields.end, offset = fields.offset;
        const unsigned int devmaj = fields.dev_major, devmin = fields.dev_minor;
        const uint64_t inode = fields.inode;
        if (n < 8) continue;
        if (devmaj != 0 || devmin != 0 || inode != 0 || offset != 0) continue;
        if (perms[3] != 'p') continue;
        if (std::string_view(mpath.data()) != "[anon:stack_and_tls:main]") continue;
        if (perms[0] != 'r') {
            LOGV("Skipping non-readable stack map at %p", reinterpret_cast<void *>(start));
            continue;
        }
        *out_start = start;
        *out_end = end;
        found = true;
        break;
    }
    fclose(f);
    return found;
}

// *********************
// Zygisk Bootstrapping
// *********************
//
// Zygisk's lifecycle is driven by several PLT function hooks in libandroid_runtime, libart, and
// libnative_bridge. As Zygote is starting up, these carefully selected functions will call into
// the respective lifecycle callbacks in Zygisk to drive the progress forward.
//
// The entire bootstrap process is shown in the graph below.
// Arrows represent control flow, and the blocks are sorted chronologically from top to bottom.
//
//       libandroid_runtime                zygisk                 libart
//
//           ┌───────┐                 ┌─────────────┐
//           │ start │                 │ remote_call │
//           └───┬───┘                 └──────┬──────┘
//               │                            │
//               │                            ▼
//               │                        ┌────────┐
//               │                        │hook_plt│
//               │                        └────────┘
//               ▼
//   ┌──────────────────────┐
//   │ strdup("ZygoteInit") │
//   └───────────┬────┬─────┘
//               │    │                ┌───────────────┐
//               │    └───────────────►│hook_zygote_jni│
//               │                     └───────────────┘       ┌─────────┐
//               │                                             │         │
//               └────────────────────────────────────────────►│   JVM   │
//                                                             │         │
//                                                             └──┬─┬────┘
//     ┌───────────────────┐                                      │ │
//     │nativeXXXSpecialize│◄─────────────────────────────────────┘ │
//     └─────────────┬─────┘                                        │
//                   │                 ┌─────────────┐              │
//                   └────────────────►│ZygiskContext│              │
//                                     └─────────────┘              ▼
//                                                       ┌─────────────────────────┐
//                                                       │pthread_attr_setstacksize│
//                                                       └──────────┬──────────────┘
//                                    ┌────────────────┐            │
//                                    │restore_plt_hook│◄───────────┘
//                                    └────────────────┘
//
// Some notes regarding the important functions/symbols during bootstrap:
//
// * HookContext::hook_plt(): hook functions like |unshare| and |strdup|
// * strdup: called in AndroidRuntime::start before calling ZygoteInit#main(...)
// * HookContext::hook_zygote_jni(): replace the process specialization functions registered
//   with register_jni_procs. This marks the final step of the code injection bootstrap process.
// * pthread_attr_setstacksize: called whenever the JVM tries to setup threads for itself. We use
//   this method to cleanup and unmap Zygisk from the process.

constexpr const char *kZygoteInit = "com.android.internal.os.ZygoteInit";
constexpr const char *kZygote = "com/android/internal/os/Zygote";

// Global contexts:
//
// HookContext lives as long as Zygisk is loaded in memory. It tracks the process's function
// hooking state and bootstraps code injection until we replace the process specialization methods.
//
// ZygiskContext lives during the process specialization process. It implements Zygisk
// features, such as loading modules and customizing process fork/specialization.

ZygiskContext *g_ctx;
HookContext *g_hook;

static void spoof_self_library_maps_locked() {
    zn::hook::withHookLocksHeld(
        [](void *) {
            modloader::WithImagesLocked(
                [](void *) { spoof_self_library_maps(/*clear_write_permission=*/false); },
                nullptr);
        },
        nullptr);
}

// -----------------------------------------------------------------

#define DCL_HOOK_FUNC(ret, func, ...)                                                              \
    ret (*old_##func)(__VA_ARGS__);                                                                \
    ret new_##func(__VA_ARGS__)

DCL_HOOK_FUNC(static char *, strdup, const char *str) {
    static std::atomic<bool> zygote_hooked{false};

    if (!zygote_hooked.load(std::memory_order_acquire) && str != nullptr && g_hook != nullptr) {
        if (str[0] == kZygoteInit[0] && strcmp(kZygoteInit, str) == 0) {
            bool expected = false;
            if (zygote_hooked.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
                if (g_hook != nullptr) {
                    static_cast<void>(g_hook->hook_zygote_jni());
                    wipe_map_infos(g_hook->cached_map_infos);
                    g_hook->cached_map_infos =
                        scan_target_map_infos({"/libandroid_runtime.so", "/libart.so"});
                }
            }
        }
    }
    return old_strdup(str);
}

namespace {

// Preserves caller errno across hook side effects.
class ScopedErrno {
public:
    ScopedErrno() noexcept : saved_(errno) {}
    ~ScopedErrno() noexcept { errno = saved_; }

    ScopedErrno(const ScopedErrno &) = delete;
    ScopedErrno &operator=(const ScopedErrno &) = delete;
    ScopedErrno(ScopedErrno &&) = delete;
    ScopedErrno &operator=(ScopedErrno &&) = delete;

private:
    int saved_;
};

}  // namespace

// Skip actual fork and return cached result (including fork failure) if applicable
DCL_HOOK_FUNC(int, fork) {
    if (g_ctx && g_ctx->fork_attempted) {
        if (g_ctx->pid < 0) errno = g_ctx->fork_errno;
        return g_ctx->pid;
    }
    const bool yuki_fork = zn::hook::prepareFork();
    const int pid = old_fork();
    ScopedErrno restore_errno;
    if (yuki_fork) {
        if (pid == 0) {
            zn::hook::afterForkChild();
        } else {
            zn::hook::afterForkParent();
        }
    }
    return pid;
}

[[nodiscard]] static bool maybe_switch_to_clean_ns() {
    if (g_ctx == nullptr || !g_ctx->is_child() ||
        g_ctx->has_flag(SERVER_FORK_AND_SPECIALIZE | MOUNT_NS_UPDATED)) {
        return false;
    }
    g_ctx->flags |= MOUNT_NS_UPDATED;
    const bool force_unmount = g_ctx->has_flag(DO_FORCE_UNMOUNT);
    const bool revert_unmount =
        (g_ctx->info_flags & (PROCESS_IS_MANAGER | PROCESS_GRANTED_ROOT)) == 0 &&
        g_ctx->has_flag(DO_REVERT_UNMOUNT);
    if (!force_unmount && !revert_unmount) {
        return false;
    }
    return ZygiskContext::switch_to_clean_mount_namespace(g_ctx->has_flag(IS_CHILD_ZYGOTE));
}

// Switch qualifying child processes into the daemon's Clean mount namespace before
// unshare(CLONE_NEWNS), and serialize zygote's own early mount-init unshare across ABIs.
DCL_HOOK_FUNC(static int, unshare, int flags) {
    {
        ScopedErrno restore_errno;
        if (flags & CLONE_NEWNS) {
            if (g_hook != nullptr && g_hook->in_zygote_mount_init()) {
                g_hook->acquire_unshare_lock();
            } else {
                static_cast<void>(maybe_switch_to_clean_ns());
            }
        }
    }
    return old_unshare(flags);
}

// Fallback for isolated / webview_zygote / MOUNT_EXTERNAL_NONE processes that drop
// privileges via setresgid()/setresuid() without ever calling unshare(CLONE_NEWNS).
// Pure setns() (without an extra unshare) preserves stock AOSP's shared-namespace
// topology so long-lived webview_zygote/app_zygote remain live-cleaned by nsdaemon,
// while nsdaemon's one-time initial re-unshare already provides contiguous mount IDs.
DCL_HOOK_FUNC(static int, setresgid, gid_t rgid, gid_t egid, gid_t sgid) {
    {
        ScopedErrno restore_errno;
        static_cast<void>(maybe_switch_to_clean_ns());
    }
    return old_setresgid(rgid, egid, sgid);
}

DCL_HOOK_FUNC(static int, setresuid, uid_t ruid, uid_t euid, uid_t suid) {
    {
        ScopedErrno restore_errno;
        static_cast<void>(maybe_switch_to_clean_ns());
    }
    return old_setresuid(ruid, euid, suid);
}

DCL_HOOK_FUNC(int, property_get, const char *key, char *value, const char *default_value) {
    static std::atomic<bool> unloader_triggered{false};

    if (g_hook == nullptr) {
        return old_property_get(key, value, default_value);
    }

    bool expected = false;
    if (unloader_triggered.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
        if (g_hook != nullptr && !g_hook->skip_hooking_unloader && !g_hook->unloader_hooked) {
            if (!g_hook->hook_unloader()) {
                unloader_triggered.store(false, std::memory_order_release);
                return old_property_get(key, value, default_value);
            }
            g_hook->skip_hooking_unloader = true;

            for (auto it = g_hook->plt_backup.rbegin(); it != g_hook->plt_backup.rend(); ++it) {
                const auto &[dev, inode, sym, old_func] = *it;
                if (*old_func == old_property_get) {
                    if (!lsplt::RegisterHook(dev, inode, sym, *old_func, nullptr) ||
                        !lsplt::CommitHook(g_hook->cached_map_infos, true)) {
                        PLOGE("unhook property_get");
                    } else {
                        g_hook->plt_backup.erase(std::next(it).base());
                    }
                    break;
                }
            }
        }
    }
    return old_property_get(key, value, default_value);
}

// We cannot directly call `munmap` to unload ourselves, otherwise when `munmap` returns,
// it will return to our code which has been unmapped, causing segmentation fault.
// Instead, we hook `pthread_attr_setstacksize` which will be called when VM daemon threads start.
static int (*old_pthread_attr_setstacksize)(void *target, size_t size);
[[clang::no_stack_protector]]
static int new_pthread_attr_setstacksize(void *target, size_t size) {
    // Manual inflight tracking (never RAII across [[clang::musttail]]).
    static std::atomic<int> inflight{0};
    inflight.fetch_add(1, std::memory_order_acq_rel);

    int res = old_pthread_attr_setstacksize(static_cast<pthread_attr_t *>(target), size);

    // Evaluate `res == 0 && gettid() == getpid()` BEFORE touching `g_hook` so sibling
    // threads never race with the main thread deleting `g_hook` during teardown.
    // teardown_armed, not should_unmap, gates this block: should_unmap means "safe to
    // musttail munmap" and is cleared whenever a restore step fails, which must not
    // disable the remaining cleanup or the retry of the restore below.
    if (res == 0 && gettid() == getpid() && g_hook != nullptr && g_hook->teardown_armed) {
        // Only perform unloading on the main thread
        if (g_hook->zygote_text_hooked) {
            if (!g_hook->restore_zygote_text_hook()) {
                // .text still detours into libzygisk.so; keep the library mapped.
                g_hook->should_unmap = false;
            }
        }

        g_hook->restore_plt_hook();
        if (g_hook->should_unmap) {
            constexpr int kMaxWaitSpins = 256;
            for (int spin = 0;
                 spin < kMaxWaitSpins && inflight.load(std::memory_order_acquire) > 1; ++spin) {
                sched_yield();
            }
            if (inflight.load(std::memory_order_acquire) > 1) {
                LOGW("keep libzygisk.so mapped: sibling thread still inside unloader hook");
                g_hook->should_unmap = false;
            }
        }
        if (g_hook->start_addr == nullptr || g_hook->block_size == 0) {
            LOGW("keep libzygisk.so mapped: invalid unmap range (%p, %zu)", g_hook->start_addr,
                 g_hook->block_size);
            g_hook->should_unmap = false;
        }
        if (!g_hook->linker_trace_cleaned) {
            // Unmapping libzygisk.so while its soinfo is still linked in the linker's
            // solist leaves a dangling dlpi_phdr pointer, crashing dl_iterate_phdr callers.
            LOGW("keep libzygisk.so mapped: solist entry was not dropped");
            g_hook->should_unmap = false;
        } else if (modloader::HasLoadedImages() || zn::hasResidentState()) {
            // Surviving custom-linker modules bind dl_iterate_phdr / dladdr / dlsym /
            // dlclose through their GOT to interpose.cpp inside libzygisk.so, and ZN
            // modules / ByteHook trampolines retain function pointers into libzygisk.so.
            // Conversely, Denylist / Excluded apps (with no pre-fork ZN modules) keep
            // both predicates false and fall through to the musttail munmap() below
            // with zero residual VMAs and zero StubPool slabs.
            LOGV("keep libzygisk.so mapped: custom-linker or ZN/ByteHook state still resident");
            g_hook->should_unmap = false;
        }
        if (g_hook->should_spoof_maps && g_hook->anonymous_memory_enabled) {
            spoof_module_maps(true);
        }
        if (!g_hook->should_unmap && g_hook->anonymous_memory_enabled) {
            // Anonymize our own mappings regardless of should_spoof_maps: we stay
            // resident, so the libzygisk.so path would otherwise remain in maps.
            // Hold hook locks + image lock so resident modules cannot write our .data/.bss
            // mid copy-and-mremap. Our .data/.bss must stay writable.
            spoof_self_library_maps_locked();
        }
        if (g_hook->should_unmap) {
            void *start_addr = g_hook->start_addr;
            size_t block_size = g_hook->block_size;

            delete g_hook;
            g_hook = nullptr;
            // Release LSPlt and idle YukiPLT heap storage before musttail munmap skips .fini_array.
            static_cast<void>(lsplt::ResetState());
            zn::hook::trimIdleStorage();
            // Clear the kCfiUncheckedShadow slots for libzygisk.so right here, adjacent to
            // the munmap and only on the path that actually unmaps: clearing pre-fork would
            // leave zygote64 / resident processes with kCfiInvalidShadow (0) while the
            // library is still mapped, and no resident path re-registers it.
            clear_cfi_shadow_for_unmap(reinterpret_cast<uintptr_t>(start_addr), block_size,
                                       /*allow_page_fold=*/true);
            // Because both `pthread_attr_setstacksize` and `munmap` have the same function
            // signature, we can use `musttail` to let the compiler reuse our stack frame and thus
            // `munmap` will directly return to the caller of `pthread_attr_setstacksize`.
            LOGV("unmap libzygisk.so loaded at %p with size %zu", start_addr, block_size);
            inflight.fetch_sub(1, std::memory_order_acq_rel);
            [[clang::musttail]] return munmap(start_addr, block_size);
        }
        if (!g_hook->zygote_text_hooked && !g_hook->natives_stuck && g_hook->plt_backup.empty()) {
            delete g_hook;
            g_hook = nullptr;
        } else {
            g_hook->teardown_armed = false;
        }
    }

    inflight.fetch_sub(1, std::memory_order_acq_rel);
    return res;
}

#undef DCL_HOOK_FUNC

bool trigger_zygote_hooks() {
    if (g_hook == nullptr) return false;
    LOGI("triggering zygote hook sequence");
    free(new_strdup(kZygoteInit));
    char buf[92];
    new_property_get("ro.product.cpu.abi", buf, "0");
    return g_hook != nullptr && g_hook->zygote_jni_hooked && g_hook->skip_hooking_unloader;
}

// -----------------------------------------------------------------
static size_t get_fd_max() {
    rlimit r{32768, 32768};
    if (getrlimit(RLIMIT_NOFILE, &r) != 0 || r.rlim_cur == RLIM_INFINITY) {
        return 65536;
    }
    return std::min<size_t>(static_cast<size_t>(r.rlim_cur), 65536);
}

ZygiskContext::ZygiskContext(JNIEnv *env, void *args)
    : env(env),
      args{args},
      process(nullptr),
      pid(-1),
      child_process(false),
      fork_attempted(false),
      fork_errno(0),
      flags(0),
      info_flags(0),
      allowed_fds(get_fd_max()),
      hook_info_lock(PTHREAD_MUTEX_INITIALIZER) {
    g_ctx = this;
}

ZygiskContext::~ZygiskContext() {
    // This global pointer points to a variable on the stack.
    // Set this to nullptr to prevent leaking local variable.
    // This also disables most plt hooked functions.
    g_ctx = nullptr;

    wipe_buffer(process_buf);
    process = nullptr;

    {
        mutex_guard lock(hook_info_lock);
        for (auto &reg : register_info) regfree(&reg.regex);
        for (auto &ign : ignore_info) regfree(&ign.regex);
        register_info.clear();
        ignore_info.clear();
    }

    if (!is_child()) return;

    // Strip out all API function pointers
    for (auto &m : modules) {
        m.clearApi();
    }
    restore_fdsan();

    // Cleanup
    //
    // The late system_server path runs the module lifecycle without installing the zygote
    // hooks, so there is no HookContext to tear down: no zygote hook to restore, and no
    // unloader PLT hook to act on should_unmap.
    if (g_hook == nullptr) return;

    // teardown_armed decouples "child teardown is due" from "safe to musttail munmap".
    g_hook->teardown_armed = true;
    g_hook->should_unmap = true;
    g_hook->restore_zygote_hook(env);
    // Unhook all libandroid_runtime.so PLT hooks unconditionally while single-threaded,
    // leaving only libart.so:pthread_attr_setstacksize armed for the child unmap path.
    g_hook->restore_android_runtime_plt_hooks();

    // Child zygotes (app_zygote / webview_zygote) stay single-threaded and invoke
    // untrusted ZygotePreload.doPreload() without starting ART daemon threads, so
    // pthread_attr_setstacksize never fires in them. Perform early teardown now.
    if (has_flag(IS_CHILD_ZYGOTE)) {
        const bool must_stay_resident = !g_hook->should_unmap || g_hook->zygote_text_hooked ||
                                        g_hook->natives_stuck || !g_hook->linker_trace_cleaned ||
                                        !g_hook->unloader_hooked || modloader::HasLoadedImages() ||
                                        zn::hasResidentState();
        if (must_stay_resident) {
            g_hook->should_unmap = false;
            g_hook->restore_plt_hook();
            if (g_hook->should_spoof_maps && g_hook->anonymous_memory_enabled) {
                spoof_module_maps(true);
            }
            if (g_hook->anonymous_memory_enabled) {
                spoof_self_library_maps_locked();
            }
            // Only free g_hook if no .text detour, JNI native hook, or PLT hook still references it.
            if (!g_hook->zygote_text_hooked && !g_hook->natives_stuck &&
                g_hook->plt_backup.empty()) {
                delete g_hook;
                g_hook = nullptr;
            } else {
                g_hook->teardown_armed = false;
            }
        } else {
            // libandroid_runtime.so PLT hooks were already unhooked above while keeping
            // libart.so:pthread_attr_setstacksize armed (should_unmap == true) so
            // isolated children forked later still cleanly musttail munmap when their
            // ART threads start.
            if (g_hook->should_spoof_maps && g_hook->anonymous_memory_enabled) {
                spoof_module_maps(true);
                g_hook->should_spoof_maps = false;
            }
            if (g_hook->anonymous_memory_enabled) {
                // Anonymizes in-place (preserving [start_addr, start_addr + block_size)).
                spoof_self_library_maps_locked();
            }
        }
    }
}

// -----------------------------------------------------------------

HookContext::HookContext(void *start_addr, size_t block_size)
    : start_addr{start_addr}, block_size{block_size} {}

HookContext::~HookContext() {
    wipe_map_infos(cached_map_infos);
    plt_backup.clear();
    plt_backup.shrink_to_fit();
    wipe_buffer(reinterpret_cast<char *>(zygote_methods.data()), sizeof(zygote_methods));
    wipe_buffer(reinterpret_cast<char *>(zygote_text_patch_addrs.data()),
                sizeof(zygote_text_patch_addrs));
    wipe_buffer(reinterpret_cast<char *>(zygote_text_orig_fns.data()),
                sizeof(zygote_text_orig_fns));
    wipe_buffer(reinterpret_cast<char *>(zygote_text_patch_idx.data()),
                sizeof(zygote_text_patch_idx));
    zygote_text_tramp_base = 0;
    zygote_text_orig = 0;
    zygote_text_backup = 0;
    zygote_text_size = 0;
    zygote_text_orig_prot = 0;
    zygote_text_hooked = false;
    zygote_text_hook_used = false;
    zygote_text_patch_count = 0;
    zygote_jni_hooked = false;
    natives_stuck = false;
    mount_ns_post_preload_checked = false;
    teardown_armed = false;
    start_addr = nullptr;
    block_size = 0;
}

// -----------------------------------------------------------------

inline void *unwind_get_region_start(_Unwind_Context *ctx) {
    auto fp = _Unwind_GetRegionStart(ctx);
#if defined(__arm__)
    // On arm32, we need to check if the pc is in thumb mode,
    // if so, we need to set the lowest bit of fp to 1
    auto pc = _Unwind_GetGR(ctx, 15);  // r15 is pc
    if (pc & 1) {
        // Thumb mode
        fp |= 1;
    }
#endif
    return reinterpret_cast<void *>(fp);
}

// -----------------------------------------------------------------

void HookContext::register_hook(dev_t dev, ino_t inode, const char *symbol, void *new_func,
                                void **old_func) {
    if (!lsplt::RegisterHook(dev, inode, symbol, new_func, old_func)) {
        LOGE("failed to register plt_hook \"%s\"\n", symbol);
        return;
    }
    plt_backup.emplace_back(dev, inode, symbol, old_func);
}

#define PLT_HOOK_REGISTER_SYM(DEV, INODE, SYM, NAME)                                               \
    register_hook(DEV, INODE, SYM, reinterpret_cast<void *>(new_##NAME),                           \
                  reinterpret_cast<void **>(&old_##NAME))

#define PLT_HOOK_REGISTER(DEV, INODE, NAME) PLT_HOOK_REGISTER_SYM(DEV, INODE, #NAME, NAME)

namespace {

std::string_view strip_deleted_suffix(std::string_view path) noexcept {
    constexpr std::string_view kDeleted = " (deleted)";
    if (path.ends_with(kDeleted)) {
        path.remove_suffix(kDeleted.size());
    }
    return path;
}

bool is_libart_path(std::string_view path) noexcept {
    path = strip_deleted_suffix(path);
    return path == "libart.so" || path.ends_with("/libart.so");
}

// Stack-buffered /proc/self/maps scan for hook_unloader() that preserves both
// libandroid_runtime.so and all segments of the resolved libart.so (matched via
// dl_iterate_phdr base address or exact basename stripping " (deleted)") plus their
// writable anonymous continuations, without leaking unrelated map paths onto the heap.
std::vector<lsplt::MapInfo> scan_unloader_map_infos(uintptr_t art_base, dev_t *out_art_dev,
                                                    ino_t *out_art_inode) {
    std::vector<lsplt::MapInfo> result;
    if (out_art_dev != nullptr) *out_art_dev = 0;
    if (out_art_inode != nullptr) *out_art_inode = 0;

    std::array<char, 4096> io_buf{};
    ScopedWipe wipe_io(io_buf);
    FILE *f = fopen("/proc/self/maps", "re");
    if (!f) return result;
    setvbuf(f, io_buf.data(), _IOFBF, io_buf.size());

    std::array<char, 1024> line{};
    ScopedWipe wipe_line(line);
    std::array<char, 512> mpath{};
    ScopedWipe wipe_mpath(mpath);

    dev_t art_dev = 0;
    uint64_t art_inode64 = 0;
    uintptr_t cont_end = 0;
    while (fgets(line.data(), static_cast<int>(line.size()), f) != nullptr) {
        if (strchr(line.data(), '\n') == nullptr) {
            int ch = 0;
            while ((ch = fgetc(f)) != '\n' && ch != EOF) {
            }
        }
        maps_parse::Fields fields{};
        char perms[8] = {};
        const int n = maps_parse::parse_line(line.data(), fields, perms, mpath.data());
        const uintptr_t start = fields.start, end = fields.end, offset = fields.offset;
        const unsigned int devmaj = fields.dev_major, devmin = fields.dev_minor;
        const uint64_t inode = fields.inode;
        if (n < 7) {
            cont_end = 0;
            continue;
        }
        const bool is_private = (perms[3] == 'p');
        uint8_t prot = 0;
        if (perms[0] == 'r') prot |= PROT_READ;
        if (perms[1] == 'w') prot |= PROT_WRITE;
        if (perms[2] == 'x') prot |= PROT_EXEC;

        const dev_t dev = static_cast<dev_t>(makedev(devmaj, devmin));
        std::string_view path_sv = (n >= 8) ? std::string_view(mpath.data()) : std::string_view{};
        const bool is_anon = path_sv.empty() || path_sv[0] == '[';

        if (!is_anon && art_inode64 == 0 && inode != 0) {
            if ((art_base != 0 && art_base >= start && art_base < end) ||
                (art_base == 0 && is_libart_path(path_sv))) {
                art_dev = dev;
                art_inode64 = inode;
            }
        }

        if (!is_private || !(prot & PROT_READ)) {
            cont_end = 0;
            continue;
        }
        if (is_anon) {
            if (cont_end != 0 && (prot & PROT_WRITE) && start == cont_end) {
                result.push_back(lsplt::MapInfo{start, end, prot, is_private, offset, dev,
                                                static_cast<ino_t>(inode), std::string(path_sv)});
                cont_end = end;
            } else {
                cont_end = 0;
            }
            continue;
        }

        const bool is_art = (art_inode64 != 0 && dev == art_dev && inode == art_inode64);
        const bool is_runtime = strip_deleted_suffix(path_sv).ends_with("/libandroid_runtime.so");
        if (is_art || is_runtime) {
            result.push_back(lsplt::MapInfo{start, end, prot, is_private, offset, dev,
                                            static_cast<ino_t>(inode), std::string(path_sv)});
            cont_end = (prot & PROT_WRITE) ? end : 0;
        } else {
            cont_end = 0;
        }
    }
    fclose(f);

    if (out_art_dev != nullptr) *out_art_dev = art_dev;
    if (out_art_inode != nullptr) *out_art_inode = static_cast<ino_t>(art_inode64);
    return result;
}

}  // namespace

bool HookContext::hook_plt() {
    ino_t android_runtime_inode = 0;
    dev_t android_runtime_dev = 0;

    wipe_map_infos(cached_map_infos);
    cached_map_infos = scan_target_map_infos({"/libandroid_runtime.so", "/libart.so"});
    for (auto &map : cached_map_infos) {
        if (map.path.ends_with("/libandroid_runtime.so")) {
            android_runtime_inode = map.inode;
            android_runtime_dev = map.dev;
            break;
        }
    }

    if (!android_runtime_inode) return false;
    PLT_HOOK_REGISTER(android_runtime_dev, android_runtime_inode, fork);
    PLT_HOOK_REGISTER(android_runtime_dev, android_runtime_inode, unshare);
    PLT_HOOK_REGISTER(android_runtime_dev, android_runtime_inode, strdup);
    PLT_HOOK_REGISTER(android_runtime_dev, android_runtime_inode, property_get);

    const bool committed = lsplt::CommitHook(cached_map_infos);
    if (!committed) LOGE("HookContext::hook_plt failed");

    // Soft-required fallback hooks for isolated / webview_zygote / MOUNT_EXTERNAL_NONE
    // processes that drop privileges without calling unshare(CLONE_NEWNS). Committed
    // separately so a missing PLT entry never causes `committed` above to fail.
    if (committed) {
        PLT_HOOK_REGISTER(android_runtime_dev, android_runtime_inode, setresgid);
        PLT_HOOK_REGISTER(android_runtime_dev, android_runtime_inode, setresuid);
        static_cast<void>(lsplt::CommitHook(cached_map_infos));
    }

    // Remove unhooked methods
    std::erase_if(plt_backup, [](const auto &t) { return *std::get<3>(t) == nullptr; });
    if (!old_setresgid) {
        LOGW("HookContext::hook_plt: setresgid PLT entry not found; relying on unshare/setresuid hooks");
    }
    if (!old_setresuid) {
        LOGW("HookContext::hook_plt: setresuid PLT entry not found; relying on unshare/setresgid hooks");
    }
    return committed && old_fork && old_unshare && old_strdup && old_property_get;
}

bool HookContext::hook_unloader() {
    if (unloader_attempted) return unloader_hooked;

    uintptr_t art_base = 0;
    dl_iterate_phdr(
        [](struct dl_phdr_info *info, size_t, void *data) -> int {
            if (info == nullptr || info->dlpi_name == nullptr) return 0;
            if (!is_libart_path(info->dlpi_name)) return 0;
            uintptr_t min_load = UINTPTR_MAX;
            if (info->dlpi_phdr != nullptr) {
                for (size_t i = 0; i < info->dlpi_phnum; ++i) {
                    const ElfW(Phdr) &ph = info->dlpi_phdr[i];
                    if (ph.p_type != PT_LOAD) continue;
                    const uintptr_t seg_start =
                        static_cast<uintptr_t>(info->dlpi_addr + ph.p_vaddr);
                    if (seg_start < min_load) min_load = seg_start;
                }
            }
            const uintptr_t base = (min_load != UINTPTR_MAX)
                                       ? min_load
                                       : static_cast<uintptr_t>(info->dlpi_addr);
            if (base != 0) {
                *static_cast<uintptr_t *>(data) = base;
                return 1;
            }
            return 0;
        },
        &art_base);

    dev_t art_dev = 0;
    ino_t art_inode = 0;
    wipe_map_infos(cached_map_infos);
    cached_map_infos = scan_unloader_map_infos(art_base, &art_dev, &art_inode);
    if (!art_inode && art_base != 0) {
        // Fallback to exact-basename path matching if dl_iterate_phdr base did not match.
        wipe_map_infos(cached_map_infos);
        cached_map_infos = scan_unloader_map_infos(0, &art_dev, &art_inode);
    }

    if (!art_inode) return false;
    unloader_attempted = true;
    PLT_HOOK_REGISTER(art_dev, art_inode, pthread_attr_setstacksize);
    if (!lsplt::CommitHook(cached_map_infos)) {
        LOGE("HookContext::hook_unloader failed");
        std::erase_if(plt_backup, [](const auto &t) { return *std::get<3>(t) == nullptr; });
        return false;
    }
    std::erase_if(plt_backup, [](const auto &t) { return *std::get<3>(t) == nullptr; });
    unloader_hooked = old_pthread_attr_setstacksize != nullptr;
    if (unloader_hooked) {
        skip_hooking_unloader = true;
    }
    return unloader_hooked;
}

void HookContext::restore_plt_hook() {
    if (plt_backup.empty()) return;
    // Unhook plt_hook
    bool all_registered = true;
    for (const auto &[dev, inode, sym, old_func] : plt_backup) {
        if (!lsplt::RegisterHook(dev, inode, sym, *old_func, nullptr)) {
            LOGE("failed to register plt_hook [%s]", sym);
            should_unmap = false;
            all_registered = false;
        }
    }
    if (!lsplt::CommitHook(cached_map_infos, true)) {
        LOGE("failed to restore plt_hook");
        should_unmap = false;
    } else if (all_registered) {
        plt_backup.clear();
    }
}

void HookContext::restore_android_runtime_plt_hooks() {
    auto *unloader_slot = reinterpret_cast<void **>(&old_pthread_attr_setstacksize);
    bool registered_any = false;
    bool all_registered = true;
    for (const auto &[dev, inode, sym, old_func] : plt_backup) {
        if (old_func == unloader_slot) continue;
        if (!lsplt::RegisterHook(dev, inode, sym, *old_func, nullptr)) {
            LOGE("failed to register plt_hook [%s]", sym);
            should_unmap = false;
            all_registered = false;
        } else {
            registered_any = true;
        }
    }
    if (!registered_any) return;
    if (!lsplt::CommitHook(cached_map_infos, true)) {
        LOGE("failed to restore android_runtime plt_hook");
        should_unmap = false;
        return;
    }
    if (all_registered) {
        std::erase_if(plt_backup, [unloader_slot](const auto &entry) {
            return std::get<3>(entry) != unloader_slot;
        });
    }
}

// -----------------------------------------------------------------

static jmethodID g_member_getModifiers = nullptr;
static jint g_modifier_native = 0;
static std::mutex g_jni_hook_init_mutex;
static bool g_jni_hook_initialized = false;

static bool ensure_jni_hook_initialized(JNIEnv *env) {
    if (env == nullptr) return false;
    std::lock_guard<std::mutex> lk(g_jni_hook_init_mutex);
    if (g_jni_hook_initialized) return true;

    auto classMember = util::jni::FindClass(env, "java/lang/reflect/Member");
    if (classMember != nullptr) {
        g_member_getModifiers = util::jni::GetMethodID(env, classMember, "getModifiers", "()I");
    }
    auto classModifier = util::jni::FindClass(env, "java/lang/reflect/Modifier");
    if (classModifier != nullptr) {
        auto fieldId = util::jni::GetStaticFieldID(env, classModifier, "NATIVE", "I");
        if (fieldId != nullptr) {
            g_modifier_native = util::jni::GetStaticIntField(env, classModifier, fieldId);
        }
    }
    if (g_member_getModifiers == nullptr || g_modifier_native == 0) return false;
    if (!util::art::ArtMethod::Init(env)) {
        LOGE("failed to init ArtMethod");
        return false;
    }
    g_jni_hook_initialized = true;
    return true;
}

bool is_samsung_b_zygote() noexcept {
    if (android_get_device_api_level() > 36) return false;
    char manufacturer[PROP_VALUE_MAX] = {};
    if (__system_property_get("ro.product.manufacturer", manufacturer) <= 0) return false;
    return strcasecmp(manufacturer, "samsung") == 0;
}

namespace {

struct PendingJniHook {
    size_t idx;
    void *original_fn;
};

#if defined(__aarch64__)

constexpr size_t kDetourBytes = 20;
constexpr size_t kTrampolineBytes = 24;

// mremap via the raw syscall so the two-call .text swap window carries no libc bookkeeping.
static void *raw_mremap(void *old_addr, size_t old_size, size_t new_size, int flags,
                        void *new_addr) noexcept {
    return reinterpret_cast<void *>(syscall(__NR_mremap, old_addr, old_size, new_size,
                                            static_cast<unsigned long>(flags), new_addr));
}

struct RuntimeTextVmaInfo {
    uintptr_t hdr_start = 0;
    uintptr_t hdr_end = 0;
    uintptr_t text_start = 0;
    uintptr_t text_end = 0;
    uintptr_t text_offset = 0;
    dev_t dev = 0;
    ino_t inode = 0;
    bool hdr_found = false;
    bool text_found = false;
    bool relro_found = false;
    bool has_bti = false;
};

static bool line_has_vmflag_token(const char *line, const char *token) noexcept {
    if (line == nullptr || token == nullptr) return false;
    if (strncmp(line, "VmFlags:", 8) != 0) return false;
    const size_t tok_len = strlen(token);
    const char *p = line + 8;
    while (*p != '\0') {
        while (*p == ' ' || *p == '\t') ++p;
        if (*p == '\0' || *p == '\n' || *p == '\r') break;
        const char *start = p;
        while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') ++p;
        if (static_cast<size_t>(p - start) == tok_len && memcmp(start, token, tok_len) == 0) {
            return true;
        }
    }
    return false;
}

// Single-pass stack-buffered /proc/self/smaps scan (zero heap allocations, no getline).
// Verifies that libandroid_runtime.so has separated offset-0 r--p header, r-xp .text,
// and RELRO (untouched r--p or LSPlt-backed ---p) VMAs sharing the same dev/inode.
static bool find_android_runtime_text_vma(RuntimeTextVmaInfo &out) noexcept {
    out = {};
    std::array<char, 4096> io_buf{};
    ScopedWipe wipe_io(io_buf);
    FILE *f = fopen("/proc/self/smaps", "re");
    if (!f) return false;
    setvbuf(f, io_buf.data(), _IOFBF, io_buf.size());

    std::array<char, 1024> line{};
    ScopedWipe wipe_line(line);
    std::array<char, 512> mpath{};
    ScopedWipe wipe_mpath(mpath);

    struct RelroCandidate {
        dev_t dev;
        ino_t ino;
        uintptr_t offset;
    };
    std::array<RelroCandidate, 8> relro_cands{};
    size_t relro_cand_count = 0;

    dev_t hdr_dev = 0;
    ino_t hdr_ino = 0;
    dev_t text_dev = 0;
    ino_t text_ino = 0;
    bool in_target_text = false;
    while (fgets(line.data(), static_cast<int>(line.size()), f) != nullptr) {
        if (strchr(line.data(), '\n') == nullptr) {
            int ch = 0;
            while ((ch = fgetc(f)) != '\n' && ch != EOF) {
            }
        }
        if (in_target_text && strncmp(line.data(), "VmFlags:", 8) == 0) {
            if (line_has_vmflag_token(line.data(), "bt")) {
                out.has_bti = true;
            }
            in_target_text = false;
            continue;
        }
        maps_parse::Fields fields{};
        char perms[8] = {};
        const int n = maps_parse::parse_line(line.data(), fields, perms, mpath.data());
        const uintptr_t start = fields.start, end = fields.end, offset = fields.offset;
        const unsigned int devmaj = fields.dev_major, devmin = fields.dev_minor;
        const uint64_t inode = fields.inode;
        if (n < 7) continue;
        // A new VMA header terminates the previous smaps block.
        in_target_text = false;
        if (n < 8 || end <= start || perms[3] != 'p') continue;
        if (!std::string_view(mpath.data()).ends_with("/libandroid_runtime.so")) continue;

        const dev_t dev = static_cast<dev_t>(makedev(devmaj, devmin));
        const ino_t ino = static_cast<ino_t>(inode);
        if (ino == 0) continue;

        const bool is_r = (perms[0] == 'r');
        const bool is_w = (perms[1] == 'w');
        const bool is_x = (perms[2] == 'x');
        const bool is_ro_or_none = (perms[0] == 'r' || perms[0] == '-') && !is_w && !is_x;
        if (is_r && !is_w && !is_x && offset == 0) {
            out.hdr_start = start;
            out.hdr_end = end;
            hdr_dev = dev;
            hdr_ino = ino;
            out.hdr_found = true;
        } else if (is_r && !is_w && is_x && offset != 0 && !out.text_found) {
            if (!out.hdr_found || (hdr_dev == dev && hdr_ino == ino)) {
                out.text_start = start;
                out.text_end = end;
                out.text_offset = offset;
                text_dev = dev;
                text_ino = ino;
                out.text_found = true;
                in_target_text = true;
            }
        } else if (is_ro_or_none && offset != 0) {
            if (relro_cand_count < relro_cands.size()) {
                relro_cands[relro_cand_count++] = RelroCandidate{dev, ino, offset};
            }
        }
    }
    fclose(f);

    if (out.hdr_found && out.text_found && hdr_dev == text_dev && hdr_ino == text_ino) {
        out.dev = hdr_dev;
        out.inode = hdr_ino;
        for (size_t i = 0; i < relro_cand_count; ++i) {
            const auto &c = relro_cands[i];
            if (c.dev == out.dev && c.ino == out.inode && c.offset != 0 &&
                c.offset != out.text_offset) {
                out.relro_found = true;
                break;
            }
        }
    }
    wipe_buffer(reinterpret_cast<char *>(relro_cands.data()), sizeof(relro_cands));
    return out.hdr_found && out.text_found && out.relro_found && out.hdr_end <= out.text_start &&
           out.text_end > out.text_start;
}

static bool compute_text_slack(const RuntimeTextVmaInfo &info, uintptr_t *out_text_used_end,
                               uintptr_t *out_tramp_base, size_t *out_slack) noexcept {
    if (out_text_used_end == nullptr || out_tramp_base == nullptr || out_slack == nullptr) {
        return false;
    }
    if (info.hdr_end > info.text_start || info.text_end <= info.text_start) {
        return false;
    }
    const size_t hdr_size = info.hdr_end - info.hdr_start;
    if (hdr_size < sizeof(Elf64_Ehdr)) return false;

    const auto *ehdr = reinterpret_cast<const Elf64_Ehdr *>(info.hdr_start);
    if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0 || ehdr->e_ident[EI_CLASS] != ELFCLASS64 ||
        ehdr->e_phentsize != sizeof(Elf64_Phdr) || ehdr->e_phnum == 0) {
        return false;
    }
    const size_t ph_table_bytes = static_cast<size_t>(ehdr->e_phnum) * sizeof(Elf64_Phdr);
    if (ehdr->e_phoff > hdr_size || ph_table_bytes > hdr_size - ehdr->e_phoff) {
        return false;
    }

    const long raw_pg = sysconf(_SC_PAGESIZE);
    const uintptr_t pg = raw_pg > 0 ? static_cast<uintptr_t>(raw_pg) : 4096u;
    const uintptr_t pg_mask = pg - 1u;

    const auto *phdrs = reinterpret_cast<const Elf64_Phdr *>(info.hdr_start + ehdr->e_phoff);
    bool found_text = false;
    uint16_t matched_index = 0;
    uintptr_t matched_load_bias = 0;
    uintptr_t matched_text_used_end = 0;
    uintptr_t matched_tramp_base = 0;
    size_t matched_slack = 0;
    for (uint16_t i = 0; i < ehdr->e_phnum; ++i) {
        const Elf64_Phdr &ph = phdrs[i];
        if (ph.p_type != PT_LOAD || (ph.p_flags & PF_X) == 0 || (ph.p_flags & PF_W) != 0) {
            continue;
        }
        if (ph.p_memsz == 0 || ph.p_vaddr > UINTPTR_MAX - ph.p_memsz) continue;
        const uintptr_t raw_vend = static_cast<uintptr_t>(ph.p_vaddr + ph.p_memsz);
        if (raw_vend > UINTPTR_MAX - pg_mask) continue;

        const uintptr_t seg_vstart = static_cast<uintptr_t>(ph.p_vaddr) & ~pg_mask;
        const uintptr_t seg_vend = (raw_vend + pg_mask) & ~pg_mask;
        if (info.text_start < seg_vstart) continue;
        const uintptr_t load_bias = info.text_start - seg_vstart;
        if (seg_vend > UINTPTR_MAX - load_bias || load_bias + seg_vend != info.text_end) continue;

        const uintptr_t text_used_end = load_bias + raw_vend;
        if (text_used_end < info.text_start || text_used_end > info.text_end) return false;
        const uintptr_t tramp_base = (text_used_end + 7u) & ~uintptr_t{7};
        if (tramp_base > info.text_end) return false;
        matched_load_bias = load_bias;
        matched_text_used_end = text_used_end;
        matched_tramp_base = tramp_base;
        matched_slack = info.text_end - tramp_base;
        matched_index = i;
        found_text = true;
        break;
    }
    if (!found_text) return false;

    for (uint16_t i = 0; i < ehdr->e_phnum; ++i) {
        const Elf64_Phdr &ph = phdrs[i];
        const bool is_relro = (ph.p_type == PT_GNU_RELRO);
        // Every other PT_LOAD (not only the writable ones) must stay clear of our .text.
        const bool is_other_load = (ph.p_type == PT_LOAD && i != matched_index);
        if (!is_relro && !is_other_load) continue;
        if (ph.p_memsz == 0 || ph.p_vaddr > UINTPTR_MAX - ph.p_memsz) return false;
        const uintptr_t raw_vend = static_cast<uintptr_t>(ph.p_vaddr + ph.p_memsz);
        if (raw_vend > UINTPTR_MAX - pg_mask) return false;

        const uintptr_t seg_vstart = static_cast<uintptr_t>(ph.p_vaddr) & ~pg_mask;
        const uintptr_t seg_vend = (raw_vend + pg_mask) & ~pg_mask;
        if (seg_vstart > UINTPTR_MAX - matched_load_bias ||
            seg_vend > UINTPTR_MAX - matched_load_bias) {
            return false;
        }
        const uintptr_t other_start = matched_load_bias + seg_vstart;
        const uintptr_t other_end = matched_load_bias + seg_vend;
        if (other_start < info.text_end && other_end > info.text_start) {
            return false;
        }
    }

    *out_text_used_end = matched_text_used_end;
    *out_tramp_base = matched_tramp_base;
    *out_slack = matched_slack;
    return true;
}

static bool is_valid_blr_landing_pad(uint32_t insn) noexcept {
    return insn == 0xd503233fu ||  // paciasp
           insn == 0xd503237fu ||  // pacibsp
           insn == 0xd503245fu ||  // bti c
           insn == 0xd50324dfu;    // bti jc
}

static bool is_aarch64_position_independent(uint32_t insn) noexcept {
    if ((insn & 0x1f000000u) == 0x10000000u) return false;  // ADR / ADRP
    if ((insn & 0x7c000000u) == 0x14000000u) return false;  // B / BL
    if ((insn & 0xff000000u) == 0x54000000u) return false;  // B.cond / BC.cond
    if ((insn & 0x7e000000u) == 0x34000000u) return false;  // CBZ / CBNZ
    if ((insn & 0x7e000000u) == 0x36000000u) return false;  // TBZ / TBNZ
    if ((insn & 0x3b000000u) == 0x18000000u) return false;  // LDR/LDRSW/PRFM literal (GPR & SIMD)
    if ((insn & 0xfe000000u) == 0xd6000000u) return false;  // BR / BLR / RET / etc.
    if ((insn & 0xff000000u) == 0xd4000000u) return false;  // SVC / HVC / BRK / HLT
    return true;
}

static bool is_process_single_threaded() noexcept {
    std::array<char, 4096> io_buf{};
    ScopedWipe wipe_io(io_buf);
    FILE *f = fopen("/proc/self/status", "re");
    if (f == nullptr) return false;
    setvbuf(f, io_buf.data(), _IOFBF, io_buf.size());

    std::array<char, 256> line{};
    ScopedWipe wipe_line(line);
    bool single_threaded = false;
    while (fgets(line.data(), static_cast<int>(line.size()), f) != nullptr) {
        if (strchr(line.data(), '\n') == nullptr) {
            int ch = 0;
            while ((ch = fgetc(f)) != '\n' && ch != EOF) {
            }
        }
        if (strncmp(line.data(), "Threads:", 8) == 0) {
            unsigned long threads = 0;
            if (sscanf(line.data() + 8, "%lu", &threads) == 1 && threads == 1) {
                single_threaded = true;
            }
            break;
        }
    }
    fclose(f);
    return single_threaded;
}

static bool install_zygote_text_hooks(HookContext *ctx, JNIMethods methods,
                                      const vector<JNINativeMethod> &hooks,
                                      const vector<PendingJniHook> &pending) {
    if (ctx == nullptr || ctx->zygote_text_hooked || pending.empty() ||
        pending.size() != hooks.size() || pending.size() > ctx->zygote_text_patch_addrs.size()) {
        return false;
    }

    if (!is_process_single_threaded()) {
        LOGW("P1 text hook: process is not single-threaded; falling back to RegisterNatives");
        return false;
    }

    RuntimeTextVmaInfo info;
    if (!find_android_runtime_text_vma(info)) {
        LOGW("P1 text hook: failed to locate separated libandroid_runtime.so segments");
        return false;
    }

    uintptr_t text_used_end = 0;
    uintptr_t tramp_base = 0;
    size_t slack = 0;
    if (!compute_text_slack(info, &text_used_end, &tramp_base, &slack) ||
        slack < pending.size() * kTrampolineBytes) {
        LOGW("P1 text hook: insufficient .text tail slack (%zu < %zu)", slack,
             pending.size() * kTrampolineBytes);
        return false;
    }

    const size_t text_size = info.text_end - info.text_start;
    std::array<uintptr_t, 8> targets{};
    std::array<int32_t, 8> b_deltas{};
    std::array<uint32_t, 8> landing_pads{};
    for (size_t k = 0; k < pending.size(); ++k) {
        const uintptr_t fn = reinterpret_cast<uintptr_t>(pending[k].original_fn);
        if (fn == 0 || (fn & 3u) != 0 || fn < info.text_start || fn > text_used_end ||
            text_used_end - fn < kDetourBytes) {
            LOGW("P1 text hook: target %p outside libandroid_runtime.so .text", pending[k].original_fn);
            return false;
        }
        for (size_t j = 0; j < k; ++j) {
            const uintptr_t prev = targets[j];
            if (fn < prev + kDetourBytes && prev < fn + kDetourBytes) {
                LOGW("P1 text hook: overlapping target prologues %p / %p",
                     reinterpret_cast<void *>(prev), reinterpret_cast<void *>(fn));
                return false;
            }
        }

        uint32_t insns[5] = {};
        memcpy(insns, reinterpret_cast<const void *>(fn), sizeof(insns));
        if (!is_valid_blr_landing_pad(insns[0])) {
            LOGW("P1 text hook: target %p lacks BTI/PAC landing pad (0x%08x)",
                 reinterpret_cast<void *>(fn), insns[0]);
            return false;
        }
        for (uint32_t insn : insns) {
            if (!is_aarch64_position_independent(insn)) {
                LOGW("P1 text hook: non-PIC prologue insn 0x%08x at %p", insn,
                     reinterpret_cast<void *>(fn));
                return false;
            }
        }

        const uintptr_t tramp_va = tramp_base + k * kTrampolineBytes;
        const int64_t delta =
            static_cast<int64_t>(fn + kDetourBytes) - static_cast<int64_t>(tramp_va + kDetourBytes);
        if ((delta & 3) != 0 || delta < -(1LL << 27) || delta >= (1LL << 27)) {
            LOGW("P1 text hook: trampoline branch out of range for %p",
                 reinterpret_cast<void *>(fn));
            return false;
        }
        targets[k] = fn;
        b_deltas[k] = static_cast<int32_t>(delta);
        // Preserve the target's own bti c / bti jc so a `j` landing pad is not dropped.
        landing_pads[k] =
            (insns[0] == 0xd503245fu || insns[0] == 0xd50324dfu) ? insns[0] : 0xd503245fu;
    }

    const unsigned long hwcap2 = getauxval(AT_HWCAP2);
    const int orig_prot =
        PROT_READ | PROT_EXEC | ((info.has_bti && (hwcap2 & HWCAP2_BTI) != 0) ? PROT_BTI : 0);

    void *patched = mmap(nullptr, text_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (patched == MAP_FAILED) {
        PLOGE("P1 text hook: mmap patched shadow failed");
        return false;
    }
    auto *patched_bytes = static_cast<uint8_t *>(patched);
    memcpy(patched_bytes, reinterpret_cast<const void *>(info.text_start), text_size);

    for (size_t k = 0; k < pending.size(); ++k) {
        const uintptr_t fn = targets[k];
        const uintptr_t tramp_va = tramp_base + k * kTrampolineBytes;
        uint8_t *tramp_dst = patched_bytes + (tramp_va - info.text_start);
        uint8_t *entry_dst = patched_bytes + (fn - info.text_start);

        // 24-byte trampoline: original 5 PIC instructions + direct B (fn + 20).
        memcpy(tramp_dst, reinterpret_cast<const void *>(fn), kDetourBytes);
        const uint32_t b_insn =
            0x14000000u | (static_cast<uint32_t>(b_deltas[k] >> 2) & 0x03ffffffu);
        memcpy(tramp_dst + kDetourBytes, &b_insn, sizeof(b_insn));

        // 20-byte BTI-safe absolute detour: <landing pad>; ldr x16, #8; br x16; .quad <lambda>.
        const uint32_t detour_stub[3] = {
            landing_pads[k],  // bti c / bti jc (preserved from the target prologue)
            0x58000050u,      // ldr x16, #8
            0xd61f0200u,      // br x16
        };
        const uintptr_t lambda_addr = reinterpret_cast<uintptr_t>(hooks[k].fnPtr);
        memcpy(entry_dst, detour_stub, sizeof(detour_stub));
        memcpy(entry_dst + sizeof(detour_stub), &lambda_addr, sizeof(lambda_addr));
    }

    __builtin___clear_cache(reinterpret_cast<char *>(patched_bytes),
                            reinterpret_cast<char *>(patched_bytes + text_size));

    if (mprotect(patched, text_size, orig_prot) != 0) {
        PLOGE("P1 text hook: mprotect patched shadow RX failed");
        munmap(patched, text_size);
        return false;
    }

    void *backup = mmap(nullptr, text_size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (backup == MAP_FAILED) {
        PLOGE("P1 text hook: mmap backup slot failed");
        munmap(patched, text_size);
        return false;
    }

    void *moved_orig = raw_mremap(reinterpret_cast<void *>(info.text_start), text_size, text_size,
                                  MREMAP_FIXED | MREMAP_MAYMOVE, backup);
    if (moved_orig == MAP_FAILED || moved_orig != backup) {
        PLOGE("P1 text hook: mremap orig -> backup failed");
        munmap(backup, text_size);
        munmap(patched, text_size);
        return false;
    }

    void *installed = raw_mremap(patched, text_size, text_size, MREMAP_FIXED | MREMAP_MAYMOVE,
                                 reinterpret_cast<void *>(info.text_start));
    if (installed == MAP_FAILED || reinterpret_cast<uintptr_t>(installed) != info.text_start) {
        const int saved_errno = errno;
        void *restored = raw_mremap(backup, text_size, text_size, MREMAP_FIXED | MREMAP_MAYMOVE,
                                    reinterpret_cast<void *>(info.text_start));
        if (restored == MAP_FAILED || reinterpret_cast<uintptr_t>(restored) != info.text_start) {
            static_cast<void>(munmap(backup, text_size));
        }
        errno = saved_errno;
        PLOGE("P1 text hook: mremap patched -> orig failed");
        munmap(patched, text_size);
        return false;
    }
    static_cast<void>(mprotect(backup, text_size, PROT_NONE));

    // Flush the live VAs: the scratch copy was flushed before mremap, but on cores with
    // VIPT I-caches and CTR_EL0.DIC == 0 the replaced VA can still hold stale lines.
    for (size_t k = 0; k < pending.size(); ++k) {
        const uintptr_t tramp_va = tramp_base + k * kTrampolineBytes;
        __builtin___clear_cache(reinterpret_cast<char *>(targets[k]),
                                reinterpret_cast<char *>(targets[k] + kDetourBytes));
        __builtin___clear_cache(reinterpret_cast<char *>(tramp_va),
                                reinterpret_cast<char *>(tramp_va + kTrampolineBytes));
    }

    ctx->zygote_text_orig = info.text_start;
    ctx->zygote_text_backup = reinterpret_cast<uintptr_t>(backup);
    ctx->zygote_text_size = text_size;
    ctx->zygote_text_orig_prot = orig_prot;
    ctx->zygote_text_patch_count = pending.size();
    ctx->zygote_text_tramp_base = tramp_base;
    for (size_t k = 0; k < pending.size(); ++k) {
        ctx->zygote_text_patch_addrs[k] = targets[k];
        ctx->zygote_text_orig_fns[k] = pending[k].original_fn;
        ctx->zygote_text_patch_idx[k] = pending[k].idx;
        methods[pending[k].idx].fnPtr =
            reinterpret_cast<void *>(tramp_base + k * kTrampolineBytes);
    }
    ctx->zygote_text_hooked = true;
    // Once the .text path is taken we never fall back to RegisterNatives on restore.
    ctx->zygote_text_hook_used = true;
    LOGI("P1 text hook: installed %zu detour(s) in libandroid_runtime.so .text (prot=0x%x, slack=%zu)",
         pending.size(), orig_prot, slack);
    return true;
}

#endif  // defined(__aarch64__)

}  // namespace

bool HookContext::restore_zygote_text_hook() noexcept {
#if defined(__aarch64__)
    if (!zygote_text_hooked || zygote_text_orig == 0 || zygote_text_backup == 0 ||
        zygote_text_size == 0) {
        return true;
    }

    auto *orig = reinterpret_cast<void *>(zygote_text_orig);
    auto *backup = reinterpret_cast<void *>(zygote_text_backup);
    const size_t text_size = zygote_text_size;
    const int orig_prot = zygote_text_orig_prot;

    // Restore original execute/BTI protection on backup BEFORE remapping so the
    // target .text VA range never experiences a PROT_NONE window in the child.
    if (mprotect(backup, text_size, orig_prot) != 0) {
        PLOGE("P1 text restore: mprotect backup failed");
        return false;
    }

    void *restored = raw_mremap(backup, text_size, text_size, MREMAP_FIXED | MREMAP_MAYMOVE, orig);
    if (restored == MAP_FAILED || restored != orig) {
        PLOGE("P1 text restore: mremap backup -> orig failed");
        static_cast<void>(mprotect(backup, text_size, PROT_NONE));
        return false;
    }

    for (size_t k = 0; k < zygote_text_patch_count; ++k) {
        const uintptr_t site = zygote_text_patch_addrs[k];
        if (site != 0) {
            __builtin___clear_cache(reinterpret_cast<char *>(site),
                                    reinterpret_cast<char *>(site + 20));
        }
        if (zygote_text_tramp_base != 0) {
            const uintptr_t tramp = zygote_text_tramp_base + k * kTrampolineBytes;
            __builtin___clear_cache(reinterpret_cast<char *>(tramp),
                                    reinterpret_cast<char *>(tramp + kTrampolineBytes));
        }
        // Point the JNI table back at the genuine implementation so nothing can reach the
        // (now restored) trampoline slot.
        const uint32_t idx = zygote_text_patch_idx[k];
        if (idx < zygote_methods.size() && zygote_text_orig_fns[k] != nullptr) {
            zygote_methods[idx].fnPtr = zygote_text_orig_fns[k];
        }
    }

    wipe_buffer(reinterpret_cast<char *>(zygote_text_patch_addrs.data()),
                sizeof(zygote_text_patch_addrs));
    wipe_buffer(reinterpret_cast<char *>(zygote_text_orig_fns.data()),
                sizeof(zygote_text_orig_fns));
    wipe_buffer(reinterpret_cast<char *>(zygote_text_patch_idx.data()),
                sizeof(zygote_text_patch_idx));
    zygote_text_tramp_base = 0;
    zygote_text_orig = 0;
    zygote_text_backup = 0;
    zygote_text_size = 0;
    zygote_text_orig_prot = 0;
    zygote_text_patch_count = 0;
    zygote_text_hooked = false;
    return true;
#else
    return true;
#endif
}

static void hook_jni_methods_impl(JNIEnv *env, const char *clz, JNIMethods methods,
                                  HookContext *text_hook_ctx = nullptr,
                                  bool prefer_static = false) {
    if (env == nullptr || clz == nullptr || methods.empty()) return;
    if (!ensure_jni_hook_initialized(env)) {
        for (auto &method : methods) {
            method.fnPtr = nullptr;
        }
        return;
    }

    auto clazz = env->FindClass(clz);
    if (clazz == nullptr) {
        env->ExceptionClear();
        for (auto &method : methods) {
            method.fnPtr = nullptr;
        }
        return;
    }

    vector<JNINativeMethod> hooks;
    vector<PendingJniHook> pending;
    vector<std::pair<std::string_view, std::string_view>> matched_keys;
    for (size_t i = 0; i < methods.size(); ++i) {
        auto &native_method = methods[i];
        // It's useful to allow nullptr function pointer for restoring hook
        if (!native_method.fnPtr || !native_method.name || !native_method.signature) continue;

        const std::string_view m_name{native_method.name};
        const std::string_view m_sig{native_method.signature};
        bool duplicate = false;
        for (const auto &[seen_name, seen_sig] : matched_keys) {
            if (seen_name == m_name && seen_sig == m_sig) {
                duplicate = true;
                break;
            }
        }
        if (duplicate) {
            LOGW("skipping duplicate JNI hook entry %s!%s%s", clz, native_method.name,
                 native_method.signature);
            native_method.fnPtr = nullptr;
            continue;
        }

        jmethodID method_id = nullptr;
        bool is_static = prefer_static;
        if (prefer_static) {
            method_id = env->GetStaticMethodID(clazz, native_method.name, native_method.signature);
            if (method_id == nullptr) {
                env->ExceptionClear();
                method_id = env->GetMethodID(clazz, native_method.name, native_method.signature);
                is_static = false;
            }
        } else {
            method_id = env->GetMethodID(clazz, native_method.name, native_method.signature);
            if (method_id == nullptr) {
                env->ExceptionClear();
                method_id =
                    env->GetStaticMethodID(clazz, native_method.name, native_method.signature);
                is_static = true;
            }
        }
        if (method_id == nullptr) {
            env->ExceptionClear();
            native_method.fnPtr = nullptr;
            continue;
        }
        auto method = util::jni::ToReflectedMethod(env, clazz, method_id, is_static);
        if (method == nullptr) {
            env->ExceptionClear();
            native_method.fnPtr = nullptr;
            continue;
        }
        auto modifier = util::jni::CallIntMethod(env, method, g_member_getModifiers);
        if ((modifier & g_modifier_native) == 0) {
            native_method.fnPtr = nullptr;
            continue;
        }
        auto artMethod = util::art::ArtMethod::FromReflectedMethod(env, method);
        if (artMethod == nullptr) {
            native_method.fnPtr = nullptr;
            continue;
        }
        auto original_method = artMethod->GetData();
        hooks.push_back(native_method);
        pending.push_back(PendingJniHook{i, original_method});
        matched_keys.emplace_back(m_name, m_sig);
        LOGV("replaced %s!%s @%p", clz, native_method.name, original_method);
    }

    if (!hooks.empty()) {
        bool installed_via_text = false;
#if defined(__aarch64__)
        if (text_hook_ctx != nullptr) {
            installed_via_text =
                install_zygote_text_hooks(text_hook_ctx, methods, hooks, pending);
        }
#else
        (void) text_hook_ctx;
#endif
        if (!installed_via_text) {
            const jint rc = env->RegisterNatives(clazz, hooks.data(), static_cast<jint>(hooks.size()));
            const bool has_exc = env->ExceptionCheck();
            if (rc != JNI_OK || has_exc) {
                if (has_exc) env->ExceptionClear();
                LOGE("RegisterNatives failed for %s (rc=%d, exc=%d)", clz, rc, has_exc ? 1 : 0);
                for (const auto &p : pending) {
                    methods[p.idx].fnPtr = nullptr;
                }
            } else {
                for (const auto &p : pending) {
                    methods[p.idx].fnPtr = p.original_fn;
                }
            }
        }
    }
    env->DeleteLocalRef(clazz);
}

void HookContext::hook_jni_methods(JNIEnv *env, const char *clz, JNIMethods methods) {
    hook_jni_methods_impl(env, clz, methods);
}

bool HookContext::hook_zygote_jni() {
    zygote_jni_hooked = false;
    auto get_created_java_vms = reinterpret_cast<jint (*)(JavaVM **, jsize, jsize *)>(
        dlsym(RTLD_DEFAULT, "JNI_GetCreatedJavaVMs"));
    if (!get_created_java_vms) {
        auto nativehelper_maps = scan_target_map_infos({"/libnativehelper.so"});
        for (auto &map : nativehelper_maps) {
            if (!map.path.ends_with("/libnativehelper.so")) continue;
            void *h = dlopen(map.path.data(), RTLD_LAZY);
            if (!h) {
                LOGW("cannot dlopen libnativehelper.so: %s", dlerror());
                break;
            }
            get_created_java_vms =
                reinterpret_cast<decltype(get_created_java_vms)>(dlsym(h, "JNI_GetCreatedJavaVMs"));
            dlclose(h);
            break;
        }
        wipe_map_infos(nativehelper_maps);
        if (!get_created_java_vms) {
            LOGW("JNI_GetCreatedJavaVMs not found");
            return false;
        }
    }
    JavaVM *vm = nullptr;
    jsize num = 0;
    jint res = get_created_java_vms(&vm, 1, &num);
    if (res != JNI_OK || vm == nullptr) return false;
    JNIEnv *env = nullptr;
    res = vm->GetEnv(reinterpret_cast<void **>(&env), JNI_VERSION_1_6);
    if (res != JNI_OK || env == nullptr) return false;

    if (!ensure_jni_hook_initialized(env)) return false;
    hook_jni_methods_impl(env, kZygote, zygote_methods, this, /*prefer_static=*/true);

    // Each Zygote entrypoint has several version variants in the table and only one
    // resolves per device. If none of a method's variants resolves (e.g. a new OS
    // changed its native signature), that entrypoint is left unhooked and injection
    // silently breaks for the affected process class. Fail loudly instead.
    bool matched_fas = false;
    const int api_level = android_get_device_api_level();
    for (const char *name :
         {"nativeForkAndSpecialize", "nativeSpecializeAppProcess", "nativeForkSystemServer"}) {
        if (api_level < 29 && strcmp(name, "nativeSpecializeAppProcess") == 0) continue;
        bool hooked = false;
        for (const auto &method : zygote_methods) {
            if (method.fnPtr != nullptr && strcmp(method.name, name) == 0) {
                hooked = true;
                break;
            }
        }
        if (hooked && strcmp(name, "nativeForkAndSpecialize") == 0) {
            matched_fas = true;
        }
        if (!hooked)
            LOGE("no matching signature for %s; injection will not work on this build", name);
    }

    bool init_mount_hooked = false;
    for (const auto &method : zygote_methods) {
        if (method.fnPtr != nullptr &&
            (strcmp(method.name, "nativeUnmountStorageOnInit") == 0 ||
             strcmp(method.name, "nativeInitNativeState") == 0)) {
            init_mount_hooked = true;
            break;
        }
    }
    if (!init_mount_hooked) {
        LOGW("no matching signature for zygote mount-init hook; cross-zygote unshare will not be serialized");
    }

    zygote_jni_hooked = matched_fas;
    return zygote_jni_hooked;
}

void HookContext::restore_zygote_hook(JNIEnv *env) {
    if (zygote_text_hooked || zygote_text_hook_used) {
        if (!restore_zygote_text_hook()) {
            // .text is still detoured into libzygisk.so: keep the library mapped.
            should_unmap = false;
        }
        return;
    }

    std::array<JNINativeMethod, std::tuple_size_v<decltype(zygote_methods)>> restore{};
    size_t count = 0;
    for (const auto &method : zygote_methods) {
        if (method.fnPtr != nullptr && method.name != nullptr && method.signature != nullptr) {
            restore[count++] = method;
        }
    }
    if (count == 0) return;

    if (env == nullptr) {
        LOGE("restore_zygote_hook: null JNIEnv with %zu active hook(s)", count);
        should_unmap = false;
        natives_stuck = true;
        return;
    }

    // Preserve any pre-existing pending JNI exception across FindClass/RegisterNatives
    // so CheckJNI never aborts and genuine Java exceptions survive teardown.
    jthrowable saved_exc = nullptr;
    if (env->ExceptionCheck()) {
        saved_exc = env->ExceptionOccurred();
        env->ExceptionClear();
    }

    jclass clazz = env->FindClass(kZygote);
    if (clazz == nullptr || env->ExceptionCheck()) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        if (clazz != nullptr) env->DeleteLocalRef(clazz);
        LOGE("restore_zygote_hook: FindClass(%s) failed", kZygote);
        should_unmap = false;
        natives_stuck = true;
    } else {
        const jint rc = env->RegisterNatives(clazz, restore.data(), static_cast<jint>(count));
        const bool has_exc = env->ExceptionCheck();
        if (rc != JNI_OK || has_exc) {
            if (has_exc) env->ExceptionClear();
            LOGE("restore_zygote_hook: RegisterNatives failed (rc=%d, exc=%d)", rc,
                 has_exc ? 1 : 0);
            should_unmap = false;
            natives_stuck = true;
        }
        env->DeleteLocalRef(clazz);
    }

    if (saved_exc != nullptr) {
        env->Throw(saved_exc);
        env->DeleteLocalRef(saved_exc);
    }
}

// -----------------------------------------------------------------

bool hook_entry(void *start_addr, size_t block_size) {
    g_hook = new HookContext(start_addr, block_size);
    if (!g_hook->hook_plt()) {
        g_hook->restore_plt_hook();
        delete g_hook;
        g_hook = nullptr;
        return false;
    }

    uintptr_t reserved_base = 0;
    size_t reserved_size = 0;
    {
        std::array<char, 256> tmp_path{};
        ScopedWipe wipe_tmp(tmp_path);
        const size_t tmp_len = zygiskd::GetTmpPath(tmp_path.data(), tmp_path.size());
        g_hook->linker_trace_cleaned =
            tmp_len > 0 &&
            clean_linker_trace(tmp_path.data(), 1, 0, true, &reserved_base, &reserved_size);
    }
    if (!g_hook->linker_trace_cleaned) {
        LOGE("failed to drop libzygisk.so from linker solist; keeping mapping to prevent "
             "dl_iterate_phdr crashes");
    }

    // The ptracer sums only path-matched mappings, missing the anonymous .bss zeromap at
    // the top of the reservation. soinfo::size is the real figure; trust it only when the
    // base agrees, so a mismatch keeps the old behaviour.
    if (reserved_base == reinterpret_cast<uintptr_t>(start_addr) && reserved_size > block_size) {
        LOGV("linker reserved %zu bytes for us, %zu more than the ptracer measured; unmapping "
             "the whole reservation",
             reserved_size, reserved_size - block_size);
        g_hook->block_size = reserved_size;
    } else if (reserved_base != reinterpret_cast<uintptr_t>(start_addr)) {
        LOGW("linker reservation base %p does not match the injected range at %p; keeping the "
             "ptracer's size %zu",
             reinterpret_cast<void *>(reserved_base), start_addr, block_size);
    }

    clean_libc_trace();
    // libzygisk.so's CFI shadow slots keep kCfiUncheckedShadow (1) here: this process may
    // stay resident (zygote64, system_server, any app with ZN modules) and never
    // re-registers them, so zeroing them pre-fork would SIGILL on CFI-checked indirect
    // calls into libzygisk.so. A child clears them only when it really unmaps, right
    // before the musttail munmap in new_pthread_attr_setstacksize().
    return true;
}

void hookJniNativeMethods(JNIEnv *env, const char *clz, JNINativeMethod *methods, int numMethods) {
    if (env == nullptr || clz == nullptr || methods == nullptr || numMethods <= 0) return;
    hook_jni_methods_impl(env, clz, {methods, static_cast<size_t>(numMethods)});
}
