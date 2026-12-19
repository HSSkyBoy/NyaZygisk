#include <cstring>
#include <dlfcn.h>
#include <pthread.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <unistd.h>
#include <unwind.h>
#include <atomic>
#include <string>
#include <vector>

#include <lsplt.hpp>

#include "android_util.hpp"
#include "daemon.hpp"
#include "elf_util.h"
#include "logging.hpp"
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

static std::vector<lsplt::MapInfo> safe_scan_map_infos() { return scan_map_infos(); }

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

// -----------------------------------------------------------------

#define DCL_HOOK_FUNC(ret, func, ...)                                                              \
    ret (*old_##func)(__VA_ARGS__);                                                                \
    ret new_##func(__VA_ARGS__)

DCL_HOOK_FUNC(static char *, strdup, const char *str) {
    static std::atomic<bool> zygote_hooked{false};
    
    if (!zygote_hooked.load(std::memory_order_acquire) && str != nullptr) {
        if (str[0] == kZygoteInit[0] && strcmp(kZygoteInit, str) == 0) {
            bool expected = false;
            if (zygote_hooked.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
                g_hook->hook_zygote_jni();
                g_hook->cached_map_infos = safe_scan_map_infos();
            }
        }
    }
    return old_strdup(str);
}

// Skip actual fork and return cached result (including fork failure) if applicable
DCL_HOOK_FUNC(int, fork) {
    if (g_ctx && g_ctx->fork_attempted) {
        if (g_ctx->pid < 0) errno = g_ctx->fork_errno;
        return g_ctx->pid;
    }
    const bool yuki_fork = zn::hook::prepareFork();
    const int pid = old_fork();
    const int saved_errno = errno;
    if (yuki_fork) {
        if (pid == 0) {
            zn::hook::afterForkChild();
        } else {
            zn::hook::afterForkParent();
        }
    }
    errno = saved_errno;
    return pid;
}

// Unmount stuffs in the process's private mount namespace
DCL_HOOK_FUNC(static int, unshare, int flags) {
    int saved_errno = errno;
    bool fallback_clean_after_unshare = false;
    if (g_ctx && (flags & CLONE_NEWNS) && !(g_ctx->flags & SERVER_FORK_AND_SPECIALIZE) &&
        !(g_ctx->flags & MOUNT_NS_UPDATED)) {
        g_ctx->flags |= MOUNT_NS_UPDATED;
        bool should_unmount = !(g_ctx->info_flags & (PROCESS_IS_MANAGER | PROCESS_GRANTED_ROOT)) &&
                              (g_ctx->flags & DO_REVERT_UNMOUNT);
        if (!should_unmount && g_hook->zygote_unmounted_times > 0) {
            ZygiskContext::update_mount_namespace(zygiskd::MountNamespace::Root);
        }
        if (should_unmount) {
            // Always switch to the daemon's cached Clean namespace BEFORE old_unshare():
            // 1. zygiskd keeps Clean refreshed on-demand whenever PID 1 gains late root/module
            //    mounts (e.g. LSPosed dex2oat wrappers or overlays that aborted zygote unmount),
            //    so relying on zygote's bounded scan rounds is no longer needed.
            // 2. Performing setns() before old_unshare(CLONE_NEWNS) lets copy_mnt_ns() assign
            //    fresh, contiguous Mount IDs with zero post-unshare umount2() gaps and without
            //    ever touching /proc/self/mountinfo in the app child.
            if (!ZygiskContext::update_mount_namespace(zygiskd::MountNamespace::Clean)) {
                // Emergency fallback when the daemon's Clean namespace is unavailable:
                // detach leftover mounts in the child's private namespace after unshare().
                fallback_clean_after_unshare = true;
            }
        }
    }

    errno = saved_errno;
    const int ret = old_unshare(flags);
    if (ret == 0 && fallback_clean_after_unshare) {
        const int post_errno = errno;
        if (ZygiskContext::clean_module_mount_traces()) {
            // Re-clone the cleaned mount table so copy_mnt_ns() allocates fresh
            // contiguous Mount IDs without post-unshare umount2() gaps.
            (void) old_unshare(CLONE_NEWNS);
        }
        errno = post_errno;
    }
    return ret;
}

DCL_HOOK_FUNC(int, property_get, const char *key, char *value, const char *default_value) {
    static std::atomic<bool> unloader_triggered{false};
    
    bool expected = false;
    if (unloader_triggered.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
        
        if (!g_hook->skip_hooking_unloader) {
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
DCL_HOOK_FUNC(static int, pthread_attr_setstacksize, void *target, size_t size) {
    int res = old_pthread_attr_setstacksize((pthread_attr_t *) target, size);

    if (g_hook != nullptr && g_hook->should_unmap && gettid() == getpid()) {
        // Only perform unloading on the main thread

        g_hook->restore_plt_hook();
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
            // Hold the image lock so resident modules cannot write our .data
            // (g_images) mid copy-and-mremap. Our .data/.bss must stay writable.
            modloader::WithImagesLocked(
                [](void *) { spoof_self_library_maps(/*clear_write_permission=*/false); },
                nullptr);
        }
        if (g_hook->should_unmap) {
            void *start_addr = g_hook->start_addr;
            size_t block_size = g_hook->block_size;

            delete g_hook;
            g_hook = nullptr;
            // Because both `pthread_attr_setstacksize` and `munmap` have the same function
            // signature, we can use `musttail` to let the compiler reuse our stack frame and thus
            // `munmap` will directly return to the caller of `pthread_attr_setstacksize`.
            LOGV("unmap libzygisk.so loaded at %p with size %zu", start_addr, block_size);
            [[clang::musttail]] return munmap(start_addr, block_size);
        }
        delete g_hook;
        g_hook = nullptr;
    }

    return res;
}

#undef DCL_HOOK_FUNC

bool trigger_zygote_hooks() {
    LOGI("triggering zygote hook sequence");
    free(new_strdup(kZygoteInit));
    char buf[92];
    new_property_get("ro.product.cpu.abi", buf, "0");
    return g_hook->skip_hooking_unloader;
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

    // Cleanup
    //
    // The late system_server path runs the module lifecycle without installing the zygote
    // hooks, so there is no HookContext to tear down: no zygote hook to restore, and no
    // unloader PLT hook to act on should_unmap.
    if (g_hook == nullptr) return;

    g_hook->should_unmap = true;
    g_hook->restore_zygote_hook(env);
}

// -----------------------------------------------------------------

HookContext::HookContext(void *start_addr, size_t block_size)
    : start_addr{start_addr}, block_size{block_size} {};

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

bool HookContext::hook_plt() {
    ino_t android_runtime_inode = 0;
    dev_t android_runtime_dev = 0;

    cached_map_infos = safe_scan_map_infos();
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

    // Remove unhooked methods
    plt_backup.erase(std::remove_if(plt_backup.begin(), plt_backup.end(),
                                    [](auto &t) { return *std::get<3>(t) == nullptr; }),
                     plt_backup.end());
    return committed && plt_backup.size() == 4 && old_fork && old_unshare && old_strdup &&
           old_property_get;
}

bool HookContext::hook_unloader() {
    if (unloader_attempted) return unloader_hooked;
    ino_t art_inode = 0;
    dev_t art_dev = 0;

    cached_map_infos = safe_scan_map_infos();
    for (auto &map : cached_map_infos) {
        if (map.path.ends_with("/libart.so")) {
            art_inode = map.inode;
            art_dev = map.dev;
            break;
        }
    }

    if (!art_inode) return false;
    unloader_attempted = true;
    PLT_HOOK_REGISTER(art_dev, art_inode, pthread_attr_setstacksize);
    if (!lsplt::CommitHook(cached_map_infos)) {
        LOGE("HookContext::hook_unloader failed");
        return false;
    }
    unloader_hooked = old_pthread_attr_setstacksize != nullptr;
    return unloader_hooked;
}

void HookContext::restore_plt_hook() {
    // Unhook plt_hook
    for (const auto &[dev, inode, sym, old_func] : plt_backup) {
        if (!lsplt::RegisterHook(dev, inode, sym, *old_func, nullptr)) {
            LOGE("failed to register plt_hook [%s]", sym);
            should_unmap = false;
        }
    }
    if (!lsplt::CommitHook(cached_map_infos, true)) {
        LOGE("failed to restore plt_hook");
        should_unmap = false;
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

static void hook_jni_methods_impl(JNIEnv *env, const char *clz, JNIMethods methods) {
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
    for (auto &native_method : methods) {
        // It's useful to allow nullptr function pointer for restoring hook
        if (!native_method.fnPtr) continue;

        auto method_id = env->GetMethodID(clazz, native_method.name, native_method.signature);
        bool is_static = false;
        if (method_id == nullptr) {
            env->ExceptionClear();
            method_id = env->GetStaticMethodID(clazz, native_method.name, native_method.signature);
            is_static = true;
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
        hooks.push_back(native_method);
        auto original_method = artMethod->GetData();
        LOGV("replaced %s!%s @%p", clz, native_method.name, original_method);
        native_method.fnPtr = original_method;
    }

    if (!hooks.empty()) {
        env->RegisterNatives(clazz, hooks.data(), hooks.size());
    }
    env->DeleteLocalRef(clazz);
}

void HookContext::hook_jni_methods(JNIEnv *env, const char *clz, JNIMethods methods) {
    hook_jni_methods_impl(env, clz, methods);
}

void HookContext::hook_zygote_jni() {
    auto get_created_java_vms = reinterpret_cast<jint (*)(JavaVM **, jsize, jsize *)>(
        dlsym(RTLD_DEFAULT, "JNI_GetCreatedJavaVMs"));
    if (!get_created_java_vms) {
        for (auto &map : cached_map_infos) {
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
        if (!get_created_java_vms) {
            LOGW("JNI_GetCreatedJavaVMs not found");
            return;
        }
    }
    JavaVM *vm = nullptr;
    jsize num = 0;
    jint res = get_created_java_vms(&vm, 1, &num);
    if (res != JNI_OK || vm == nullptr) return;
    JNIEnv *env = nullptr;
    res = vm->GetEnv(reinterpret_cast<void **>(&env), JNI_VERSION_1_6);
    if (res != JNI_OK || env == nullptr) return;

    if (!ensure_jni_hook_initialized(env)) return;
    hook_jni_methods(env, kZygote, zygote_methods);

    // Each Zygote entrypoint has several version variants in the table and only one
    // resolves per device. If none of a method's variants resolves (e.g. a new OS
    // changed its native signature), that entrypoint is left unhooked and injection
    // silently breaks for the affected process class. Fail loudly instead.
    for (const char *name :
         {"nativeForkAndSpecialize", "nativeSpecializeAppProcess", "nativeForkSystemServer"}) {
        bool hooked = false;
        for (const auto &method : zygote_methods) {
            if (method.fnPtr != nullptr && strcmp(method.name, name) == 0) {
                hooked = true;
                break;
            }
        }
        if (!hooked)
            LOGE("no matching signature for %s; injection will not work on this build", name);
    }
}

void HookContext::restore_zygote_hook(JNIEnv *env) {
    hook_jni_methods(env, kZygote, zygote_methods);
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
    char tmp_path[256];
    size_t tmp_len = zygiskd::GetTmpPath(tmp_path, sizeof(tmp_path));
    g_hook->linker_trace_cleaned = tmp_len > 0 && clean_linker_trace(tmp_path, 1, 0, true,
                                                                     &reserved_base, &reserved_size);
    wipe_buffer(tmp_path);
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
             (void *) reserved_base, start_addr, block_size);
    }
    return true;
}

void hookJniNativeMethods(JNIEnv *env, const char *clz, JNINativeMethod *methods, int numMethods) {
    if (env == nullptr || clz == nullptr || methods == nullptr || numMethods <= 0) return;
    hook_jni_methods_impl(env, clz, {methods, static_cast<size_t>(numMethods)});
}
