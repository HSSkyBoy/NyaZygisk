#include <dlfcn.h>
#include <sys/mman.h>
#include <unistd.h>

#include <cstdint>
#include <cstring>

#include "daemon.hpp"
#include "logging.hpp"
#include "module.hpp"
#include "module_loader.hpp"
#include "obfuscated_string.hpp"
#include "system_server.hpp"
#include "trace.hpp"
#include "zn_api.hpp"
#include "zn_hook.hpp"
#include "zn_loader.hpp"
#include <lsplt.hpp>
#include "zygisk.hpp"

using namespace std;

#if defined(__aarch64__)
// Naked tail target for the non-resident ZN_OTHER path. entry() musttail-branches here
// with a matching signature (no UB function-pointer cast), and this body only emits a
// direct `b munmap`: direct branches are not BTI-checked, no stack frame is built, and
// LR still points at entry()'s caller, so munmap() returns straight to the tracer.
[[gnu::naked, gnu::noinline]] static int zn_munmap_tail(void *, size_t, const char *, TraceMode,
                                                        uint32_t) {
    __asm__("b munmap");
}
#endif

static void spoof_self_library_maps_locked() {
    zn::hook::withHookLocksHeld(
        [](void*) {
            modloader::WithImagesLocked(
                [](void*) { spoof_self_library_maps(/*clear_write_permission=*/false); }, nullptr);
        },
        nullptr);
}

extern "C" [[gnu::visibility("default")]] [[clang::no_stack_protector]]
int entry(void* addr, size_t size, const char* path, TraceMode mode, uint32_t config_bits) {
    LOGI("zygisk library injected, version %s [mode: %d]", ZKSU_VERSION, mode);

    if ((config_bits & kEntryConfigValid) != 0) {
        const bool anon_mem = (config_bits & kEntryConfigAnonMem) != 0;
        const bool custom_linker = (config_bits & kEntryConfigCustomLinker) != 0;
        const int plt_engine =
            static_cast<int>((config_bits >> kEntryConfigPltShift) & kEntryConfigPltMask);
        set_config_overrides(anon_mem, custom_linker, plt_engine);
    }
    const bool should_clear_ptrace_msg =
        (config_bits & kEntryConfigValid) == 0 ||
        (config_bits & kEntryConfigClearPtraceMsg) != 0;

    if (mode == TraceMode::ZN_OTHER) {
        int boot_fd = static_cast<int>(reinterpret_cast<uintptr_t>(path));
        if (boot_fd >= 0) {
            zn::loadModulesFromBootstrapFd(boot_fd);
            close(boot_fd);
        }
        uintptr_t reserved_base = 0;
        size_t reserved_size = 0;
        const bool linker_cleaned =
            clean_self_linker_trace(1, 0, true, &reserved_base, &reserved_size);
        clean_libc_trace();
        if (zn::hasResidentState() || modloader::HasLoadedImages()) {
            if (is_anonymous_memory_enabled()) {
                spoof_self_library_maps_locked();
            }
            return 1;
        }
        if (!linker_cleaned || addr == nullptr || size == 0) {
            if (is_anonymous_memory_enabled()) {
                spoof_self_library_maps_locked();
            }
            return 0;
        }
        size_t unmap_size = size;
        if (reserved_base == reinterpret_cast<uintptr_t>(addr) && reserved_size > size) {
            unmap_size = reserved_size;
        }
        zn::hook::trimIdleStorage();
#if defined(__aarch64__)
        static_cast<void>(lsplt::ResetState());
        // Only clear the CFI shadow when the munmap below really happens.
        // Never fold shadow pages to PROT_NONE in multi-threaded ZN_OTHER processes.
        clear_cfi_shadow_for_unmap(reinterpret_cast<uintptr_t>(addr), unmap_size,
                                   /*allow_page_fold=*/false);
        [[clang::musttail]] return zn_munmap_tail(addr, unmap_size, path, mode, config_bits);
#else
        // No tail-munmap on this ABI: stay mapped and anonymize ourselves, keeping the
        // CFI shadow (kCfiUncheckedShadow) intact for the still-reachable library.
        (void) unmap_size;
        if (is_anonymous_memory_enabled()) {
            spoof_self_library_maps_locked();
        }
        return 0;
#endif
    }

    zygiskd::Init(path);
    zn::initHookEngine();

    if (zn::isHyosSpawner()) {
        LOGI("Running inside hyos_spawner, initializing HyperOS Runtime");
        zn::initHyosRuntime();
        // The daemon may have been spawned moments ago for this very process.
        zn::loadAllModules(5);
        char tmp_path[256];
        if (zygiskd::GetTmpPath(tmp_path, sizeof(tmp_path)) > 0) {
            clean_linker_trace(tmp_path, 1, 0, true);
        }
        wipe_buffer(tmp_path);
        clean_libc_trace();
        if (is_anonymous_memory_enabled()) {
            spoof_self_library_maps_locked();
        }
        return 1;
    }

    constexpr uint64_t kBuildId = zygiskd::Fnv1a64BuildId(ZKSU_VERSION);
    if (!zygiskd::PingHeartbeat(kBuildId)) {
        LOGE("zygisk daemon is not running or build_id mismatched");
        return 0;
    }

    switch (mode) {
    case TraceMode::SYSTEM_SERVER:
        // No zygote hooks here: system_server never forks an app, and it is already
        // specialized, so the lifecycle is driven directly instead.
        trigger_system_server_hooks();
        return 1;
    case TraceMode::STANDALONE:
        if (!hook_entry(addr, size)) return 0;
        static_cast<void>(zygiskd::InitSharedMemory());
        if (should_clear_ptrace_msg) {
            send_seccomp_event_if_needed();
        }
        // A zygote caught at its entry point runs these itself on the way up. One that
        // was already running is past that point, so drive them here before loading ZN
        // modules (which may spawn threads and preclude single-threaded .text hooking).
        if (!trigger_zygote_hooks()) return 0;
        // Load Zygisk Next modules matching current process
        zn::loadAllModules();
        if (g_hook != nullptr) {
            static_cast<void>(g_hook->cache_clean_mount_namespace());
        }
        cache_cfi_shadow_for_unmap();
        return 1;
    default:
        if (!hook_entry(addr, size)) return 0;
        static_cast<void>(zygiskd::InitSharedMemory());
        if (should_clear_ptrace_msg) {
            send_seccomp_event_if_needed();
        }
        // Load Zygisk Next modules matching current process
        zn::loadAllModules();
        return 1;
    }
}

/**
 * @brief Intercepts calls to __cxa_atexit to prevent registration of exit handlers.
 *
 * This function serves as a local replacement for the __cxa_atexit provided by libc.
 * By providing our own version, the dynamic linker resolves any calls from within our
 * injector library (and its static dependencies) to this function instead of the real one.
 *
 * @param func The function pointer (destructor) to be registered.
 * @param arg  A pointer to the argument for the function (the 'this' pointer for an object).
 * @param dso  A handle to the shared object that is registering the handler.
 * @return int Always returns 0 to indicate success, tricking the caller into thinking
 *             the handler was registered while we have actually blocked it.
 */
extern "C" [[gnu::visibility("hidden")]] int __cxa_atexit(void (*func)(void*), void* arg,
                                                          void* dso) {
#if !defined(NDEBUG) && !defined(ZYGISK_INJECTOR_NO_LOG)
    // Dl_info will be filled with information about the library
    // containing the function pointer 'func'.
    Dl_info info;

    // Use dladdr() to resolve the function pointer to a library and symbol.
    if (dladdr(reinterpret_cast<const void*>(func), &info)) {
        // Successfully resolved the address.
        const char* library_path = info.dli_fname ? info.dli_fname : "<unknown library>";
        const char* symbol_name = info.dli_sname ? info.dli_sname : "<unknown symbol>";

        LOGV("atexit registration BLOCKED [func, lib, sym, obj, dso]: [%p, %s, %s, %p, %p]", func,
             library_path, symbol_name, arg, dso);

    } else {
        // dladdr() failed. We can still log the raw pointer.
        LOGV("atexit registration BLOCKED for function at %p without library information).", func);
    }
#else
    (void) func;
    (void) arg;
    (void) dso;
#endif

    return 0;
}
