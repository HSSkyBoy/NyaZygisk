#include "module.hpp"

#include <android/dlext.h>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <fcntl.h>
#include <limits.h>
#include <mntent.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <lsplt.hpp>
#include <algorithm>
#include <array>
#include <cstddef>
#include <memory>
#include <string_view>
#include <type_traits>

#include "daemon.hpp"
#include "dl.hpp"
#include "files.hpp"
#include "logging.hpp"
#include "module_loader.hpp"
#include "obfuscated_string.hpp"
#include "solist.hpp"
#include "misc.hpp"
#include "zygisk.hpp"
#include "zn_api.hpp"
#include "zn_hook.hpp"

// Compile-time ABI parity checks against the public Zygisk API (loader/src/include/api.hpp).
static_assert(sizeof(AppSpecializeArgs_v5) == sizeof(zygisk::AppSpecializeArgs));
static_assert(alignof(AppSpecializeArgs_v5) == alignof(zygisk::AppSpecializeArgs));
static_assert(sizeof(AppSpecializeArgs_v3) + sizeof(void *) == sizeof(AppSpecializeArgs_v5));
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Winvalid-offsetof"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Winvalid-offsetof"
#endif
static_assert(sizeof(AppSpecializeArgs_v3) ==
              offsetof(zygisk::AppSpecializeArgs, mount_sysprop_overrides));
static_assert(offsetof(AppSpecializeArgs_v3, fds_to_ignore) ==
              offsetof(zygisk::AppSpecializeArgs, fds_to_ignore));
static_assert(offsetof(AppSpecializeArgs_v3, is_child_zygote) ==
              offsetof(zygisk::AppSpecializeArgs, is_child_zygote));
static_assert(offsetof(AppSpecializeArgs_v3, is_top_app) ==
              offsetof(zygisk::AppSpecializeArgs, is_top_app));
static_assert(offsetof(AppSpecializeArgs_v3, pkg_data_info_list) ==
              offsetof(zygisk::AppSpecializeArgs, pkg_data_info_list));
static_assert(offsetof(AppSpecializeArgs_v3, whitelisted_data_info_list) ==
              offsetof(zygisk::AppSpecializeArgs, whitelisted_data_info_list));
static_assert(offsetof(AppSpecializeArgs_v3, mount_data_dirs) ==
              offsetof(zygisk::AppSpecializeArgs, mount_data_dirs));
static_assert(offsetof(AppSpecializeArgs_v3, mount_storage_dirs) ==
              offsetof(zygisk::AppSpecializeArgs, mount_storage_dirs));
#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

static_assert(sizeof(ServerSpecializeArgs_v1) == sizeof(zygisk::ServerSpecializeArgs));
static_assert(alignof(ServerSpecializeArgs_v1) == alignof(zygisk::ServerSpecializeArgs));

static_assert(std::is_standard_layout_v<module_abi_v1>);
static_assert(std::is_standard_layout_v<zygisk::internal::module_abi>);
static_assert(sizeof(module_abi_v1) == sizeof(zygisk::internal::module_abi));
static_assert(offsetof(module_abi_v1, api_version) ==
              offsetof(zygisk::internal::module_abi, api_version));
static_assert(offsetof(module_abi_v1, impl) ==
              offsetof(zygisk::internal::module_abi, impl));
static_assert(offsetof(module_abi_v1, preAppSpecialize) ==
              offsetof(zygisk::internal::module_abi, preAppSpecialize));
static_assert(offsetof(module_abi_v1, postAppSpecialize) ==
              offsetof(zygisk::internal::module_abi, postAppSpecialize));
static_assert(offsetof(module_abi_v1, preServerSpecialize) ==
              offsetof(zygisk::internal::module_abi, preServerSpecialize));
static_assert(offsetof(module_abi_v1, postServerSpecialize) ==
              offsetof(zygisk::internal::module_abi, postServerSpecialize));

static_assert(std::is_standard_layout_v<api_abi_base>);
static_assert(std::is_standard_layout_v<zygisk::internal::api_table>);
static_assert(sizeof(api_abi_v4) == sizeof(zygisk::internal::api_table));
static_assert(alignof(api_abi_v4) == alignof(zygisk::internal::api_table));
static_assert(offsetof(api_abi_base, impl) ==
              offsetof(zygisk::internal::api_table, impl));
static_assert(offsetof(api_abi_base, registerModule) ==
              offsetof(zygisk::internal::api_table, registerModule));
static_assert(sizeof(api_abi_base) ==
              offsetof(zygisk::internal::api_table, hookJniNativeMethods));

// Weak-linked Bionic fdsan API (introduced in Android 10 / API 29).
// Using `int` matches the C ABI of `enum android_fdsan_error_level` (0 = DISABLED)
// while compiling cleanly even when minSdk < 29.
extern "C" {
[[gnu::weak]] int android_fdsan_get_error_level();
[[gnu::weak]] int android_fdsan_set_error_level(int new_level);
}

// Structure for the getdents64 syscall
struct linux_dirent64 {
    uint64_t         d_ino;
    int64_t          d_off;
    unsigned short   d_reclen;
    unsigned char    d_type;
    char             d_name[];
};

// Extremely fast inline string-to-int parser (avoids atoi overhead)
static inline int fast_atoi(const char* str) {
    int val = 0;
    while (*str >= '0' && *str <= '9') {
        val = val * 10 + (*str++ - '0');
    }
    return val;
}

using namespace std;

ZygiskModule::ZygiskModule(int id, void *handle, void *entry)
    : id(id), handle(handle), entry{entry}, api{}, mod{nullptr} {
    // Make sure all pointers are null
    memset(&api, 0, sizeof(api));
    api.base.impl = this;
    api.base.registerModule = &ZygiskModule::RegisterModuleImpl;
}

bool ZygiskModule::RegisterModuleImpl(ApiTable *api, long *module) {
    if (api == nullptr || module == nullptr) return false;

    long api_version = *module;
    // Unsupported version
    if (api_version < 1 || api_version > ZYGISK_API_VERSION) return false;

    // Set the actual module_abi*
    api->base.impl->mod = {module};

    // Fill in API accordingly with module API version
    if (api_version >= 1) {
        api->v1.hookJniNativeMethods = hookJniNativeMethods;
        api->v1.pltHookRegister = [](auto a, auto b, auto c, auto d) {
            if (g_ctx) g_ctx->plt_hook_register(a, b, c, d);
        };
        api->v1.pltHookExclude = [](auto a, auto b) {
            if (g_ctx) g_ctx->plt_hook_exclude(a, b);
        };
        api->v1.pltHookCommit = []() { return g_ctx && g_ctx->plt_hook_commit(); };
        api->v1.connectCompanion = [](ZygiskModule *m) { return m ? m->connectCompanion() : -1; };
        api->v1.setOption = [](ZygiskModule *m, auto opt) {
            if (m) m->setOption(opt);
        };
    }
    if (api_version >= 2) {
        api->v2.getModuleDir = [](ZygiskModule *m) { return m ? m->getModuleDir() : -1; };
        api->v2.getFlags = [](auto) { return ZygiskModule::getFlags(); };
    }
    if (api_version >= 4) {
        api->v4.pltHookCommit = []() {
            auto maps = scan_map_infos();
            const bool ok = lsplt::CommitHook(maps);
            wipe_map_infos(maps);
            return ok;
        };
        api->v4.pltHookRegister = [](dev_t dev, ino_t inode, const char *symbol, void *fn,
                                     void **backup) {
            if (dev == 0 || inode == 0 || symbol == nullptr || fn == nullptr) return;
            lsplt::RegisterHook(dev, inode, symbol, fn, backup);
        };
        api->v4.exemptFd = [](int fd) { return g_ctx && g_ctx->exempt_fd(fd); };
    }

    return true;
}

bool ZygiskModule::valid() const {
    if (mod.api_version == nullptr) return false;
    switch (*mod.api_version) {
    case 5:
    case 4:
    case 3:
    case 2:
    case 1:
        return mod.v1->impl && mod.v1->preAppSpecialize && mod.v1->postAppSpecialize &&
               mod.v1->preServerSpecialize && mod.v1->postServerSpecialize;
    default:
        return false;
    }
}

/* Zygisksu changed: Use own zygiskd */
int ZygiskModule::connectCompanion() const { return zygiskd::ConnectCompanion(id); }

/* Zygisksu changed: Use own zygiskd */
int ZygiskModule::getModuleDir() const { return zygiskd::GetModuleDir(id); }

void ZygiskModule::setOption(zygisk::Option opt) {
    if (g_ctx == nullptr) return;
    switch (opt) {
    case zygisk::FORCE_DENYLIST_UNMOUNT:
        g_ctx->flags |= DO_FORCE_UNMOUNT;
        break;
    case zygisk::DLCLOSE_MODULE_LIBRARY:
        unload = true;
        break;
    }
}

uint32_t ZygiskModule::getFlags() { return g_ctx ? (g_ctx->info_flags & ~PRIVATE_MASK) : 0; }

bool ZygiskModule::tryUnload() {
    if (!unload || handle == nullptr) return false;
    if (!modloader::Dlclose(handle)) return false;
    unload = false;
    handle = nullptr;
    return true;
}

bool ZygiskModule::loadedBySystem() const { return !modloader::IsCustom(handle); }

// -----------------------------------------------------------------

#define call_app(method)                                                                           \
    switch (*mod.api_version) {                                                                    \
    case 1:                                                                                        \
    case 2: {                                                                                      \
        AppSpecializeArgs_v1 a(args);                                                              \
        mod.v1->method(mod.v1->impl, &a);                                                          \
        break;                                                                                     \
    }                                                                                              \
    case 3:                                                                                        \
    case 4:                                                                                        \
    case 5:                                                                                        \
        mod.v1->method(mod.v1->impl, args);                                                        \
        break;                                                                                     \
    }

void ZygiskModule::preAppSpecialize(AppSpecializeArgs_v5 *args) const { call_app(preAppSpecialize) }

void ZygiskModule::postAppSpecialize(const AppSpecializeArgs_v5 *args) const {
    call_app(postAppSpecialize)
}

void ZygiskModule::preServerSpecialize(ServerSpecializeArgs_v1 *args) const {
    mod.v1->preServerSpecialize(mod.v1->impl, args);
}

void ZygiskModule::postServerSpecialize(const ServerSpecializeArgs_v1 *args) const {
    mod.v1->postServerSpecialize(mod.v1->impl, args);
}

// -----------------------------------------------------------------

void ZygiskContext::plt_hook_register(const char *regex, const char *symbol, void *fn,
                                      void **backup) {
    if (regex == nullptr || symbol == nullptr || fn == nullptr) return;
    regex_t re;
    if (regcomp(&re, regex, REG_NOSUB) != 0) return;
    mutex_guard lock(hook_info_lock);
    register_info.emplace_back(RegisterInfo{re, symbol, fn, backup});
}

void ZygiskContext::plt_hook_exclude(const char *regex, const char *symbol) {
    if (!regex) return;
    regex_t re;
    if (regcomp(&re, regex, REG_NOSUB) != 0) return;
    mutex_guard lock(hook_info_lock);
    ignore_info.emplace_back(IgnoreInfo{re, symbol ?: ""});
}

void ZygiskContext::plt_hook_process_regex(const std::vector<lsplt::MapInfo> &maps) {
    if (register_info.empty()) return;
    for (const auto &map : maps) {
        if (map.offset != 0 || !map.is_private || !(map.perms & PROT_READ)) continue;
        for (auto &reg : register_info) {
            if (regexec(&reg.regex, map.path.data(), 0, nullptr, 0) != 0) continue;
            bool ignored = false;
            for (auto &ign : ignore_info) {
                if (!ign.symbol.empty() && ign.symbol != reg.symbol) continue;
                if (regexec(&ign.regex, map.path.data(), 0, nullptr, 0) == 0) {
                    ignored = true;
                    break;
                }
            }
            if (!ignored) {
                lsplt::RegisterHook(map.dev, map.inode, reg.symbol, reg.callback, reg.backup);
            }
        }
    }
}

bool ZygiskContext::plt_hook_commit() {
    auto maps = scan_map_infos();
    {
        mutex_guard lock(hook_info_lock);
        plt_hook_process_regex(maps);
        for (auto &reg : register_info) regfree(&reg.regex);
        for (auto &ign : ignore_info) regfree(&ign.regex);
        register_info.clear();
        ignore_info.clear();
    }
    const bool ok = lsplt::CommitHook(maps);
    wipe_map_infos(maps);
    return ok;
}

// -----------------------------------------------------------------

// Targets that a process forked from zygote is allowed to carry, in the order of
// the kPathAllowlist that AOSP's own descriptor check walks in
// frameworks/base/core/jni/fd_utils.cpp, so keeping the two in sync stays a
// plain diff. Its /dev/socket entries are left out: a socket reads back from
// /proc/self/fd as socket:[inode] rather than as a path, so no readlink can
// match one, and the framework replaces the sockets it allows with /dev/null in
// place rather than carrying them into the child.
//
// FileDescriptorAllowlist::IsAllowed() accepts more than this list through
// prefix and suffix rules: framework and APEX jars, resource overlays, their
// idmaps and ART's boot image memfd. Zygote opens those before our snapshot, so
// they never reach this check, and the list mirrors the static allowlist alone
// rather than growing a second copy of those rules.
static constexpr const char *kAllowedFdTargets[] = {
    "/dev/null",
    "/sys/kernel/debug/tracing/trace_marker",
    "/sys/kernel/tracing/trace_marker",
    "/system/framework/framework-res.apk",
    "/dev/urandom",
    "/dev/ion",
    "/dev/dri/renderD129",
    "/dev/stune/foreground/tasks",
    "/dev/blkio/tasks",
    "/metadata/aconfig/maps/system.package.map",
    "/metadata/aconfig/maps/system.flag.map",
    "/metadata/aconfig/boot/system.val",
};

static constexpr size_t kFdTargetMax = 256;

static bool is_allowed_fd_target(const char *target) {
    for (const char *allowed : kAllowedFdTargets) {
        if (strcmp(target, allowed) == 0) return true;
    }
    return false;
}

void ZygiskContext::sanitize_fds() {
    if (!is_child()) {
        return;
    }

    if (can_exempt_fd() && !exempted_fds.empty()) {
        auto mark_allowed = [&](int fd) {
            if (fd < 0 || fd >= 65536) return;
            if (static_cast<size_t>(fd) >= allowed_fds.size()) {
                allowed_fds.resize(static_cast<size_t>(fd) + 1, false);
            }
            allowed_fds[static_cast<size_t>(fd)] = true;
        };

        auto clear_jni_exception = [&]() {
            if (env->ExceptionCheck()) {
                env->ExceptionClear();
            }
        };

        auto build_fd_array = [&](const jint *old_arr, int old_len) -> jintArray {
            if (old_len < 0) return nullptr;
            if (exempted_fds.size() > static_cast<size_t>(INT_MAX - old_len)) {
                LOGW("exempted_fds overflow: old_len=%d exempted=%zu", old_len,
                     exempted_fds.size());
                return nullptr;
            }
            const int total_len = old_len + static_cast<int>(exempted_fds.size());
            jintArray array = env->NewIntArray(total_len);
            if (array == nullptr) {
                clear_jni_exception();
                return nullptr;
            }
            if (old_arr != nullptr && old_len > 0) {
                env->SetIntArrayRegion(array, 0, old_len, old_arr);
                if (env->ExceptionCheck()) {
                    env->ExceptionClear();
                    env->DeleteLocalRef(array);
                    return nullptr;
                }
            }
            env->SetIntArrayRegion(array, old_len, static_cast<int>(exempted_fds.size()),
                                   exempted_fds.data());
            if (env->ExceptionCheck()) {
                env->ExceptionClear();
                env->DeleteLocalRef(array);
                return nullptr;
            }
            return array;
        };

        jintArray new_fd_list = nullptr;
        if (jintArray fdsToIgnore = *args.app->fds_to_ignore) {
            const int len = env->GetArrayLength(fdsToIgnore);
            if (env->ExceptionCheck()) {
                env->ExceptionClear();
            } else if (len == 0) {
                new_fd_list = build_fd_array(nullptr, 0);
            } else if (len > 0) {
                jint *arr = env->GetIntArrayElements(fdsToIgnore, nullptr);
                if (arr != nullptr) {
                    for (int i = 0; i < len; ++i) {
                        mark_allowed(arr[i]);
                    }
                    new_fd_list = build_fd_array(arr, len);
                    env->ReleaseIntArrayElements(fdsToIgnore, arr, JNI_ABORT);
                } else {
                    clear_jni_exception();
                }
            }
        } else {
            new_fd_list = build_fd_array(nullptr, 0);
        }

        if (new_fd_list != nullptr && !env->ExceptionCheck()) {
            for (int fd : exempted_fds) {
                mark_allowed(fd);
            }
            *args.app->fds_to_ignore = new_fd_list;
        } else {
            clear_jni_exception();
            if (new_fd_list != nullptr) {
                env->DeleteLocalRef(new_fd_list);
            }
        }
    }

    // Close all forbidden fds using direct syscall
    int fd_dir = open("/proc/self/fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd_dir >= 0) {
        char buf[4096];
        int nread;
        [[maybe_unused]] int closed = 0, kept = 0;
        while ((nread = syscall(__NR_getdents64, fd_dir, buf, sizeof(buf))) > 0) {
            for (int bpos = 0; bpos < nread;) {
                auto d = reinterpret_cast<struct linux_dirent64*>(buf + bpos);
                if (d->d_name[0] >= '0' && d->d_name[0] <= '9') {
                    int fd = fast_atoi(d->d_name);
                    if (fd >= 0 && fd != fd_dir && (static_cast<size_t>(fd) >= allowed_fds.size() || !allowed_fds[fd])) {
                        char target[kFdTargetMax] = "<unreadable>";
                        if (ssize_t len = readlinkat(fd_dir, d->d_name, target, sizeof(target) - 1); len >= 0) {
                            target[len] = '\0';
                        }
                        if (is_allowed_fd_target(target)) {
                            LOGD("keeping fd %d, opened after snapshot: %s", fd, target);
                            ++kept;
                        } else {
                            LOGD("closing fd %d: %s", fd, target);
                            close(fd);
                            ++closed;
                        }
                    }
                }
                bpos += d->d_reclen;
            }
        }
        close(fd_dir);
        LOGD("sanitized fds of [%s]: %d closed, %d kept",
             process ? process : (has_flag(SERVER_FORK_AND_SPECIALIZE) ? "system_server" : "(null)"),
             closed, kept);
    }
    restore_fdsan();
}

void ZygiskContext::restore_fdsan() noexcept {
    if (fdsan_disabled && android_fdsan_set_error_level != nullptr) {
        android_fdsan_set_error_level(saved_fdsan_level);
        fdsan_disabled = false;
    }
}

bool ZygiskContext::exempt_fd(int fd) {
    if (has_flag(POST_SPECIALIZE | SKIP_CLOSE_LOG_PIPE)) return true;
    if (!can_exempt_fd()) return false;
    exempted_fds.push_back(fd);
    LOGV("exempt fd %d", fd);
    return true;
}

bool ZygiskContext::can_exempt_fd() const {
    return has_flag(APP_FORK_AND_SPECIALIZE) && args.app->fds_to_ignore;
}

static int sigmask(int how, int signum) {
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, signum);
    return sigprocmask(how, &set, nullptr);
}

void ZygiskContext::fork_pre() {
    // Do our own fork before loading any 3rd party code
    // First block SIGCHLD, unblock after original fork is done
    sigmask(SIG_BLOCK, SIGCHLD);
    if (android_fdsan_get_error_level != nullptr && android_fdsan_set_error_level != nullptr) {
        saved_fdsan_level = android_fdsan_get_error_level();
        fdsan_saved = true;
    }
    fork_attempted = true;
    const bool yuki_fork = zn::hook::prepareFork();
    pid = old_fork();
    const int saved_errno = errno;
    if (yuki_fork) {
        if (pid == 0) {
            zn::hook::afterForkChild();
        } else {
            zn::hook::afterForkParent();
        }
    }
    if (pid < 0) {
        fork_errno = saved_errno;
        errno = saved_errno;
        return;
    }
    child_process = (pid == 0);

    if (!is_child()) return;

    // Restore the real libandroid_runtime.so .text before any module callback runs. A
    // module that scans /proc/self/maps for the r-xp VMA of libandroid_runtime.so (or
    // inline-hooks it) must see the file-backed mapping, not our shadow copy, and ~ZygiskContext()
    // would otherwise mremap the backup over whatever the module patched in.
    if (g_hook != nullptr && g_hook->zygote_text_hooked) {
        static_cast<void>(g_hook->restore_zygote_text_hook());
    }

    // Suppress Bionic fdsan aborts in the child while closing stray FDs in fork_pre()
    // and sanitize_fds(); restore_fdsan() restores saved_fdsan_level immediately after.
    if (fdsan_saved && android_fdsan_set_error_level != nullptr) {
        android_fdsan_set_error_level(0);
        fdsan_disabled = true;
    }

    // Record all open fds using direct syscall to avoid heap allocations
    int fd_dir = open("/proc/self/fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd_dir >= 0) {
        char buf[4096];
        int nread;
        while ((nread = syscall(__NR_getdents64, fd_dir, buf, sizeof(buf))) > 0) {
            for (int bpos = 0; bpos < nread;) {
                auto d = reinterpret_cast<struct linux_dirent64*>(buf + bpos);

                // Only parse if it starts with a number (valid FD)
                if (d->d_name[0] >= '0' && d->d_name[0] <= '9') {
                    int fd = fast_atoi(d->d_name);
                    if (fd >= 0 && static_cast<size_t>(fd) < allowed_fds.size()) {
                        allowed_fds[fd] = true;
                    } else if (fd > static_cast<int>(allowed_fds.size()) - 1 && fd < 65536) {
                        allowed_fds.resize(static_cast<size_t>(fd) + 1, false);
                        allowed_fds[fd] = true;
                    } else if (fd != fd_dir) {
                        close(fd);
                    }
                }
                bpos += d->d_reclen;
            }
        }
        if (static_cast<size_t>(fd_dir) < allowed_fds.size()) {
            allowed_fds[fd_dir] = false;
        }
        close(fd_dir);
    }
}

void ZygiskContext::fork_post() {
    // Unblock SIGCHLD in case the original method didn't
    sigmask(SIG_UNBLOCK, SIGCHLD);
}

/* Zygisksu changed: Load module fds */
void ZygiskContext::run_modules_pre() {
    auto ms = zygiskd::ReadModules();
    auto size = ms.size();
    for (size_t i = 0; i < size; i++) {
        auto &m = ms[i];
        bool via_system = false;
        void *handle = modloader::Dlopen(m.memfd.get(), kZygiskModuleMemfdName, &via_system);
        if (!handle) continue;
        void *entry = modloader::Dlsym(handle, "zygisk_module_entry");
        if (!entry) {
            bool closed = modloader::Dlclose(handle);
            if (via_system) {
                extra_system_loaded++;
                if (closed) extra_system_unloaded++;
            }
            continue;
        }
        modules.emplace_back(i, handle, entry);
    }

    auto clear_pending_exception = [&]() {
        if (env != nullptr && env->ExceptionCheck()) {
            env->ExceptionClear();
        }
    };

    for (auto it = modules.begin(); it != modules.end();) {
        it->onLoad(env);
        clear_pending_exception();
        if (!it->valid()) {
            bool by_system = it->loadedBySystem();
            it->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            bool closed = it->tryUnload();
            if (by_system) {
                extra_system_loaded++;
                if (closed) extra_system_unloaded++;
            }
            it = modules.erase(it);
            continue;
        }
        if (has_flag(APP_SPECIALIZE)) {
            it->preAppSpecialize(args.app);
        } else if (has_flag(SERVER_FORK_AND_SPECIALIZE)) {
            it->preServerSpecialize(args.server);
        }
        clear_pending_exception();
        ++it;
    }
}

void ZygiskContext::run_modules_post() {
    flags |= POST_SPECIALIZE;

    size_t modules_unloaded = 0;
    for (const auto &m : modules) {
        if (has_flag(APP_SPECIALIZE)) {
            m.postAppSpecialize(args.app);
        } else if (has_flag(SERVER_FORK_AND_SPECIALIZE)) {
            m.postServerSpecialize(args.server);
        }
        if (env != nullptr && env->ExceptionCheck()) {
            env->ExceptionClear();
        }
    }

    // Only modules that fell back to the system linker ended up in solist and
    // bumped g_module_load_counter; custom-linker modules leave no such trace,
    // so the scrub accounting must count only the system-loaded ones.
    size_t system_loaded = extra_system_loaded;
    size_t system_unloaded = extra_system_unloaded;
    for (const auto &m : modules) {
        if (m.loadedBySystem()) system_loaded++;
    }

    // Reverse: the allocator is LIFO, so releasing back to front hands the blocks back
    // in ascending order and leaves the allocation sequence monotonic.
    for (auto it = modules.rbegin(); it != modules.rend(); ++it) {
        bool by_system = it->loadedBySystem();
        if (it->tryUnload()) {
            modules_unloaded++;
            if (by_system) system_unloaded++;
        }
    }

    if (modules.size() > 0 || extra_system_loaded > 0) {
        LOGV("modules unloaded: %zu/%zu (system-loaded: %zu)", modules_unloaded, modules.size(),
             system_loaded);
        if (modules_unloaded > 0 || extra_system_unloaded > 0) clean_libc_trace();
        // Custom-linker modules are not in solist, so only scrub when something went
        // through the system loader fallback.
        if (system_loaded > 0) {
            clean_linker_trace(kZygiskModuleMemfdName, system_loaded, system_unloaded, true);
        }
        if (g_hook != nullptr) {
            g_hook->should_spoof_maps =
                has_flag(APP_SPECIALIZE) && (modules.size() - modules_unloaded) > 0;
        }
    }
}

void ZygiskContext::capture_process_name() {
    process = nullptr;
    process_buf[0] = '\0';
    if (env == nullptr || args.app == nullptr) return;
    jstring orig_jstr = args.app->nice_name;
    if (orig_jstr == nullptr) return;
    const char *utf = env->GetStringUTFChars(orig_jstr, nullptr);
    if (utf == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return;
    }
    const size_t len = strnlen(utf, sizeof(process_buf) - 1);
    memcpy(process_buf, utf, len);
    process_buf[len] = '\0';
    env->ReleaseStringUTFChars(orig_jstr, utf);
    process = process_buf;
}

void ZygiskContext::app_specialize_pre() {
    constexpr uid_t kAidUserOffset = 100000;
    constexpr uid_t kAidWebviewZygote = 1053;

    uid_t uid = args.app->uid;
    const uid_t app_id = uid % kAidUserOffset;
    const bool is_isolated_aid =
        (app_id >= AID_ISOLATED_START && app_id <= AID_ISOLATED_END);
    if (is_isolated_aid && args.app->app_data_dir) {
        jstring data_dir_jstr = args.app->app_data_dir;
        const char *data_dir = env->GetStringUTFChars(data_dir_jstr, nullptr);
        if (data_dir != nullptr) {
            struct stat st{};
            if (stat(data_dir, &st) != -1) {
                // Correct uid for isolated services / app-zygotes
                uid = st.st_uid;
            }
            LOGV("Found isolated/app-zygote process [uid:%d, data_dir:%s]", uid, data_dir);
            env->ReleaseStringUTFChars(data_dir_jstr, data_dir);
        } else if (env->ExceptionCheck()) {
            env->ExceptionClear();
        }
    }

    const bool is_unresolved_isolated =
        is_isolated_aid && uid == static_cast<uid_t>(args.app->uid);

    // Unresolved isolated processes (e.g. 99000..99999 without a stat-able app_data_dir)
    // cannot be mapped back to an owning app UID, so avoid polling/polluting zygiskd's
    // ProcessFlags cache: skip module loading (treat as excluded) and route directly into
    // the Clean mount namespace.
    if (!is_unresolved_isolated && (info_flags == 0 || uid != static_cast<uid_t>(args.app->uid))) {
        info_flags = zygiskd::GetProcessFlags(uid);
    }
    // Release the inherited RO SHM mapping as soon as UID flags are read so
    // module pre-hooks and app code never observe the SHM VMA in /proc/self/maps.
    zygiskd::UnmapSharedMemory();

    if ((info_flags & UNMOUNT_MASK) == UNMOUNT_MASK) {
        LOGV("[%s] is on the denylist", process ? process : "(null)");
        flags |= DO_REVERT_UNMOUNT;
    }

    // Treat the WebView app-zygote as if it were on the denylist so that the isolated
    // processes it forks share the same clean mount namespace as every other isolated
    // process. The app-zygote's sandboxed children inherit its namespace directly, so
    // routing it down the revert-unmount path is what keeps the mount view uniform
    // across all isolated processes.
    const bool is_webview_zygote =
        (process != nullptr && strcmp(process, "webview_zygote") == 0) ||
        static_cast<uid_t>(args.app->uid) == kAidWebviewZygote;
    if (is_webview_zygote) {
        flags |= DO_REVERT_UNMOUNT;
    }

    const bool is_child_zygote =
        is_webview_zygote ||
        (args.app->is_child_zygote != nullptr && *args.app->is_child_zygote);
    if (is_child_zygote) {
        flags |= IS_CHILD_ZYGOTE;
    }

    // Keep all isolated processes and app-zygotes aligned with webview_zygote in the Clean
    // mount namespace, unless a resolved owning UID explicitly opts out of unmount
    // (exclude_unmount=0: PROCESS_EXCLUDED without UNMOUNT_MASK) or is manager/root
    // (preserving independent DO_FORCE_UNMOUNT honoring in maybe_switch_to_clean_ns()).
    if (is_unresolved_isolated) {
        flags |= DO_REVERT_UNMOUNT;
    } else if (is_isolated_aid) {
        const bool exclude_opt_out =
            (info_flags & PROCESS_EXCLUDED) == PROCESS_EXCLUDED &&
            (info_flags & UNMOUNT_MASK) == 0;
        const bool is_privileged_owner =
            (info_flags & (PROCESS_IS_MANAGER | PROCESS_GRANTED_ROOT)) != 0;
        if (!exclude_opt_out && !is_privileged_owner) {
            flags |= DO_REVERT_UNMOUNT;
        }
    }

    // User apps picked in the WebUI never load any module. The daemon only ever sets this
    // flag for regular app uids, so system_server and system apps are not affected.
    // Unresolved isolated processes also skip module loading so excluded apps' isolated
    // services cannot bypass the exclusion list.
    const bool excluded =
        is_unresolved_isolated || (info_flags & PROCESS_EXCLUDED) == PROCESS_EXCLUDED;
    if (excluded) {
        LOGV("[%s] is excluded from loading modules (unresolved_isolated=%d)",
             process ? process : "(null)", is_unresolved_isolated ? 1 : 0);
    }

    flags |= APP_SPECIALIZE;
    if (!excluded) run_modules_pre();
}

void ZygiskContext::app_specialize_post() {
    run_modules_post();

    if ((info_flags & PROCESS_IS_MANAGER) == PROCESS_IS_MANAGER) {
        LOGI("current uid %d is manager!", args.app->uid);
        setenv("ZYGISK_ENABLED", "1", 1);
    }
}

void ZygiskContext::server_specialize_pre() {
    zygiskd::UnmapSharedMemory();
    run_modules_pre();
}

void ZygiskContext::server_specialize_post() {
    run_modules_post();
    zygiskd::SystemServerStarted();
}

// -----------------------------------------------------------------

static void scrub_bionic_mntbuf(std::string_view clean_mounts);

void ZygiskContext::nativeSpecializeAppProcess_pre() {
    child_process = true;
    // Same early restore as the forked children: this path specializes an already-existing
    // process, so restore before run_modules_pre() touches libandroid_runtime.so.
    if (g_hook != nullptr && g_hook->zygote_text_hooked) {
        static_cast<void>(g_hook->restore_zygote_text_hook());
    }
    if (g_hook != nullptr && !g_hook->unloader_hooked) {
        g_hook->hook_unloader();
    }
    capture_process_name();
    LOGV("pre specialize [%s]", process ? process : "(null)");
    if (g_hook != nullptr) {
        g_hook->anonymous_memory_enabled = is_anonymous_memory_enabled();
    }
    zn::initHookEngine();
    if (g_hook != nullptr && !g_hook->mount_ns_cached) {
        // Cache from parent zygote rather than self so zygiskd never reads this
        // app process's /proc/<pid>/mountinfo (which would advance its inode ctime).
        const pid_t ppid = getppid();
        if (ppid > 1) {
            if (auto clean_mounts = zygiskd::CacheMountNamespace(ppid)) {
                ScopedWipe wipe_mounts(*clean_mounts);
                g_hook->mount_ns_cached = true;
                scrub_bionic_mntbuf(*clean_mounts);
            }
        }
    }
    // App specialize does not check FD
    flags |= SKIP_CLOSE_LOG_PIPE;
    app_specialize_pre();
}

void ZygiskContext::nativeSpecializeAppProcess_post() {
    LOGV("post specialize [%s]", process ? process : "(null)");
    zygiskd::UnmapSharedMemory();
    app_specialize_post();
}

void ZygiskContext::nativeForkSystemServer_pre() {
    LOGV("pre forkSystemServer");
    if (g_hook != nullptr) {
        g_hook->anonymous_memory_enabled = is_anonymous_memory_enabled();
    }
    flags |= SERVER_FORK_AND_SPECIALIZE;

    if (g_hook != nullptr) {
        // Re-read current main stack VMA bounds via zero-heap-allocation scan
        // so mincore() in Fossil::MountArgv::find() always queries live stack pages
        // without leaking /proc/self/maps paths into zygote64's heap.
        uintptr_t stack_start = 0;
        uintptr_t stack_end = 0;
        if (find_main_stack_bounds(&stack_start, &stack_end)) {
            spoof_zygote_fossil(reinterpret_cast<char *>(stack_start),
                                reinterpret_cast<char *>(stack_end), "ref_profiles");
        }

        if (g_hook->cache_clean_mount_namespace(/*force_recheck=*/true)) {
            g_hook->mount_ns_post_preload_checked = true;
        }
        if (!g_hook->cfi_shadow_cached) {
            cache_cfi_shadow_for_unmap();
            g_hook->cfi_shadow_cached = true;
        }
    }

    fork_pre();
    if (is_child()) {
        if (g_hook != nullptr && !g_hook->mount_ns_cached) {
            static_cast<void>(g_hook->cache_clean_mount_namespace());
        }
        server_specialize_pre();
    }
    sanitize_fds();
}

void ZygiskContext::nativeForkSystemServer_post() {
    if (is_child()) {
        LOGV("post forkSystemServer");
        zygiskd::UnmapSharedMemory();
        server_specialize_post();
    }
    fork_post();
}

namespace {
struct EndMntEntDeleter {
    void operator()(FILE *fp) const noexcept { endmntent(fp); }
};
}  // namespace

static void scrub_bionic_mntbuf(std::string_view clean_mounts) {
    // Bionic's getmntent() stores its 1024-byte line buffer (mntent_strings[BUFSIZ]) in
    // per-thread bionic_tls, which fork() copies from zygote's main thread into every child.
    // Lead with a 1023-byte comment line ('#' + 1021 spaces + '\n') so the very first
    // fgets(..., 1024, fp) overwrites every byte of that buffer before parsing clean entries.
    constexpr size_t kBionicMntBufSize = 1024;
    static_assert(kBionicMntBufSize == BUFSIZ);
    constexpr size_t kCommentPaddingLen = kBionicMntBufSize - 3;

    std::string buf;
    buf.reserve(kBionicMntBufSize + clean_mounts.size());
    buf.push_back('#');
    buf.append(kCommentPaddingLen, ' ');
    buf.push_back('\n');
    buf.append(clean_mounts);
    ScopedWipe wipe_buf(buf);

    using MntFilePtr = std::unique_ptr<FILE, EndMntEntDeleter>;
    if (MntFilePtr fp{fmemopen(buf.data(), buf.size(), "r")}; fp) {
        while (getmntent(fp.get()) != nullptr) {
        }
    }
}

HookContext::ScopedZygoteMountInit::ScopedZygoteMountInit(HookContext *hook) noexcept
    : hook_(hook) {
    if (hook_ != nullptr) {
        ++hook_->zygote_mount_init_depth;
    }
}

HookContext::ScopedZygoteMountInit::~ScopedZygoteMountInit() {
    if (hook_ != nullptr && hook_->zygote_mount_init_depth > 0) {
        --hook_->zygote_mount_init_depth;
        if (hook_->zygote_mount_init_depth == 0) {
            static_cast<void>(hook_->cache_clean_mount_namespace());
            hook_->release_unshare_lock();
        }
    }
}

HookContext::ScopedZygoteMountInit HookContext::enter_zygote_mount_init() noexcept {
    return ScopedZygoteMountInit(this);
}

void HookContext::acquire_unshare_lock() {
    if (unshare_lock_fd) return;
    unshare_lock_fd = zygiskd::AcquireUnshareLock();
    if (!unshare_lock_fd) {
        LOGW("failed to acquire cross-zygote unshare lock; proceeding without serialization");
    }
}

void HookContext::release_unshare_lock() { unshare_lock_fd.reset(); }

bool HookContext::cache_clean_mount_namespace(bool force_recheck) {
    if (mount_ns_cached && !force_recheck) return true;
    auto clean_mounts = zygiskd::CacheMountNamespace(getpid());
    if (!clean_mounts) {
        return false;
    }
    ScopedWipe wipe_mounts(*clean_mounts);
    mount_ns_cached = true;
    scrub_bionic_mntbuf(*clean_mounts);
    return true;
}

void ZygiskContext::nativeForkAndSpecialize_pre() {
    if (g_hook != nullptr) {
        g_hook->anonymous_memory_enabled = is_anonymous_memory_enabled();
        if (!g_hook->unloader_hooked) {
            g_hook->hook_unloader();
        }
        const bool force_recheck = !g_hook->mount_ns_post_preload_checked;
        if (g_hook->cache_clean_mount_namespace(force_recheck) && force_recheck) {
            g_hook->mount_ns_post_preload_checked = true;
        }
        if (!g_hook->cfi_shadow_cached) {
            cache_cfi_shadow_for_unmap();
            g_hook->cfi_shadow_cached = true;
        }
    }
    flags |= APP_FORK_AND_SPECIALIZE;

    fork_pre();
    if (is_child()) {
        capture_process_name();
        LOGV("pre forkAndSpecialize [%s]", process ? process : "(null)");
        app_specialize_pre();
    }

    sanitize_fds();
}

void ZygiskContext::nativeForkAndSpecialize_post() {
    if (is_child()) {
        LOGV("post forkAndSpecialize [%s]", process ? process : "(null)");
        zygiskd::UnmapSharedMemory();
        app_specialize_post();
    }
    fork_post();
}

// -----------------------------------------------------------------

bool ZygiskContext::switch_to_clean_mount_namespace(bool is_child_zygote) {
    LOGV("switching to Clean mount namespace (is_child_zygote=%d)", is_child_zygote ? 1 : 0);

    UniqueFd ns_fd = zygiskd::GetCleanMountNamespace(is_child_zygote);
    if (!ns_fd) {
        LOGW("Clean mount namespace unavailable or skipped (is_child_zygote=%d)",
             is_child_zygote ? 1 : 0);
        return false;
    }

    if (setns(ns_fd.get(), CLONE_NEWNS) != 0) {
        PLOGE("setns for Clean mount namespace");
        return false;
    }

    return true;
}

