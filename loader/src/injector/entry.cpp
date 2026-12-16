#include <dlfcn.h>

#include "daemon.hpp"
#include "logging.hpp"
#include "module.hpp"
#include "module_loader.hpp"
#include "system_server.hpp"
#include "trace.hpp"
#include "zygisk.hpp"
#include "zn_loader.hpp"
#include "zn_api.hpp"

using namespace std;

#include <unistd.h>

extern "C" [[gnu::visibility("default")]]
int entry(void* addr, size_t size, const char* path, TraceMode mode) {
    LOGI("zygisk library injected, version %s [mode: %d]", ZKSU_VERSION, mode);

    if (mode == TraceMode::ZN_OTHER) {
        int boot_fd = static_cast<int>(reinterpret_cast<uintptr_t>(path));
        if (boot_fd >= 0) {
            zn::loadModulesFromBootstrapFd(boot_fd);
            close(boot_fd);
        }
        clean_linker_trace("libzygisk.so", 1, 0, true);
        clean_libc_trace();
        if (is_anonymous_memory_enabled()) {
            modloader::WithImagesLocked(
                [](void*) {
                    spoof_virtual_maps("libzygisk.so", /*private_only=*/true,
                                       /*clear_write_permission=*/false);
                },
                nullptr);
        }
        return zn::hasResidentState() ? 1 : 0;
    }

    zygiskd::Init(path);
    zn::initHookEngine();

    if (zn::isHyosSpawner()) {
        LOGI("Running inside hyos_spawner, initializing HyperOS Runtime");
        zn::initHyosRuntime();
        // The daemon may have been spawned moments ago for this very process.
        zn::loadAllModules(5);
        clean_linker_trace(zygiskd::GetTmpPath().data(), 1, 0, true);
        clean_libc_trace();
        if (is_anonymous_memory_enabled()) {
            modloader::WithImagesLocked(
                [](void*) {
                    spoof_virtual_maps("libzygisk.so", /*private_only=*/true,
                                       /*clear_write_permission=*/false);
                },
                nullptr);
        }
        return 1;
    }

    if (!zygiskd::PingHeartbeat()) {
        LOGE("zygisk daemon is not running");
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
        send_seccomp_event_if_needed();
        // Load Zygisk Next modules matching current process
        zn::loadAllModules();
        // A zygote caught at its entry point runs these itself on the way up. One that
        // was already running is past that point, so drive them here.
        if (!trigger_zygote_hooks()) return 0;
        if (g_hook != nullptr && !g_hook->mount_ns_cached &&
            zygiskd::CacheMountNamespace(getpid())) {
            g_hook->mount_ns_cached = true;
        }
        return 1;
    default:
        if (!hook_entry(addr, size)) return 0;
        send_seccomp_event_if_needed();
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
extern "C" int __cxa_atexit(void (*func)(void*), void* arg, void* dso) {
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

    return 0;
}
