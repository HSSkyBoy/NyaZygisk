#pragma once

#include <regex.h>

#include <array>
#include <bitset>
#include <initializer_list>
#include <list>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

#include "api.hpp"
#include "daemon.hpp"
#include "lsplt.hpp"
#include "zygisk.hpp"

struct ZygiskContext;
struct HookContext;
struct ZygiskModule;

struct AppSpecializeArgs_v1;
using AppSpecializeArgs_v2 = AppSpecializeArgs_v1;
struct AppSpecializeArgs_v3;
using AppSpecializeArgs_v4 = AppSpecializeArgs_v3;
struct AppSpecializeArgs_v5;

struct module_abi_v1;
using module_abi_v2 = module_abi_v1;
using module_abi_v3 = module_abi_v1;
using module_abi_v4 = module_abi_v1;
using module_abi_v5 = module_abi_v1;

struct api_abi_v1;
struct api_abi_v2;
using api_abi_v3 = api_abi_v2;
struct api_abi_v4;
using api_abi_v5 = api_abi_v4;

union ApiTable;

struct AppSpecializeArgs_v3 {
    jint &uid;
    jint &gid;
    jintArray &gids;
    jint &runtime_flags;
    jobjectArray &rlimits;
    jint &mount_external;
    jstring &se_info;
    jstring &nice_name;
    jstring &instruction_set;
    jstring &app_data_dir;

    jintArray *fds_to_ignore = nullptr;
    jboolean *is_child_zygote = nullptr;
    jboolean *is_top_app = nullptr;
    jobjectArray *pkg_data_info_list = nullptr;
    jobjectArray *whitelisted_data_info_list = nullptr;
    jboolean *mount_data_dirs = nullptr;
    jboolean *mount_storage_dirs = nullptr;

    AppSpecializeArgs_v3(jint &uid, jint &gid, jintArray &gids, jint &runtime_flags,
                         jobjectArray &rlimits, jint &mount_external, jstring &se_info,
                         jstring &nice_name, jstring &instruction_set, jstring &app_data_dir)
        : uid(uid),
          gid(gid),
          gids(gids),
          runtime_flags(runtime_flags),
          rlimits(rlimits),
          mount_external(mount_external),
          se_info(se_info),
          nice_name(nice_name),
          instruction_set(instruction_set),
          app_data_dir(app_data_dir) {}
};

struct AppSpecializeArgs_v5 : public AppSpecializeArgs_v3 {
    jboolean *mount_sysprop_overrides = nullptr;

    AppSpecializeArgs_v5(jint &uid, jint &gid, jintArray &gids, jint &runtime_flags,
                         jobjectArray &rlimits, jint &mount_external, jstring &se_info,
                         jstring &nice_name, jstring &instruction_set, jstring &app_data_dir)
        : AppSpecializeArgs_v3(uid, gid, gids, runtime_flags, rlimits, mount_external, se_info,
                               nice_name, instruction_set, app_data_dir) {}
};

struct AppSpecializeArgs_v1 {
    jint &uid;
    jint &gid;
    jintArray &gids;
    jint &runtime_flags;
    jint &mount_external;
    jstring &se_info;
    jstring &nice_name;
    jstring &instruction_set;
    jstring &app_data_dir;

    jboolean *const is_child_zygote;
    jboolean *const is_top_app;
    jobjectArray *const pkg_data_info_list;
    jobjectArray *const whitelisted_data_info_list;
    jboolean *const mount_data_dirs;
    jboolean *const mount_storage_dirs;

    AppSpecializeArgs_v1(const AppSpecializeArgs_v5 *a)
        : uid(a->uid),
          gid(a->gid),
          gids(a->gids),
          runtime_flags(a->runtime_flags),
          mount_external(a->mount_external),
          se_info(a->se_info),
          nice_name(a->nice_name),
          instruction_set(a->instruction_set),
          app_data_dir(a->app_data_dir),
          is_child_zygote(a->is_child_zygote),
          is_top_app(a->is_top_app),
          pkg_data_info_list(a->pkg_data_info_list),
          whitelisted_data_info_list(a->whitelisted_data_info_list),
          mount_data_dirs(a->mount_data_dirs),
          mount_storage_dirs(a->mount_storage_dirs) {}
};

struct ServerSpecializeArgs_v1 {
    jint &uid;
    jint &gid;
    jintArray &gids;
    jint &runtime_flags;
    jlong &permitted_capabilities;
    jlong &effective_capabilities;

    ServerSpecializeArgs_v1(jint &uid, jint &gid, jintArray &gids, jint &runtime_flags,
                            jlong &permitted_capabilities, jlong &effective_capabilities)
        : uid(uid),
          gid(gid),
          gids(gids),
          runtime_flags(runtime_flags),
          permitted_capabilities(permitted_capabilities),
          effective_capabilities(effective_capabilities) {}
};

struct module_abi_v1 {
    long api_version;
    void *impl;
    void (*preAppSpecialize)(void *, void *);
    void (*postAppSpecialize)(void *, const void *);
    void (*preServerSpecialize)(void *, void *);
    void (*postServerSpecialize)(void *, const void *);
};

enum : uint32_t {
    PROCESS_GRANTED_ROOT = zygisk::StateFlag::PROCESS_GRANTED_ROOT,
    PROCESS_ON_DENYLIST = zygisk::StateFlag::PROCESS_ON_DENYLIST,

    PROCESS_EXCLUDED = (1u << 26),
    PROCESS_IS_MANAGER = (1u << 27),
    PROCESS_ROOT_IS_APATCH = (1u << 28),
    PROCESS_ROOT_IS_KSU = (1u << 29),
    PROCESS_ROOT_IS_MAGISK = (1u << 30),

    PRIVATE_MASK = (PROCESS_EXCLUDED | PROCESS_IS_MANAGER | PROCESS_ROOT_IS_APATCH |
                    PROCESS_ROOT_IS_KSU | PROCESS_ROOT_IS_MAGISK),
    UNMOUNT_MASK = PROCESS_ON_DENYLIST
};

struct api_abi_base {
    ZygiskModule *impl;
    bool (*registerModule)(ApiTable *, long *);
};

struct api_abi_v1 : public api_abi_base {
    /* 0 */ void (*hookJniNativeMethods)(JNIEnv *, const char *, JNINativeMethod *, int);
    /* 1 */ void (*pltHookRegister)(const char *, const char *, void *, void **);
    /* 2 */ void (*pltHookExclude)(const char *, const char *);
    /* 3 */ bool (*pltHookCommit)();
    /* 4 */ int (*connectCompanion)(ZygiskModule *);
    /* 5 */ void (*setOption)(ZygiskModule *, zygisk::Option);
};

struct api_abi_v2 : public api_abi_v1 {
    /* 6 */ int (*getModuleDir)(ZygiskModule *);
    /* 7 */ uint32_t (*getFlags)(ZygiskModule *);
};

struct api_abi_v4 : public api_abi_base {
    /* 0 */ void (*hookJniNativeMethods)(JNIEnv *, const char *, JNINativeMethod *, int);
    /* 1 */ void (*pltHookRegister)(dev_t, ino_t, const char *, void *, void **);
    /* 2 */ bool (*exemptFd)(int);
    /* 3 */ bool (*pltHookCommit)();
    /* 4 */ int (*connectCompanion)(ZygiskModule *);
    /* 5 */ void (*setOption)(ZygiskModule *, zygisk::Option);
    /* 6 */ int (*getModuleDir)(ZygiskModule *);
    /* 7 */ uint32_t (*getFlags)(ZygiskModule *);
};

union ApiTable {
    api_abi_base base;
    api_abi_v1 v1;
    api_abi_v2 v2;
    api_abi_v4 v4;
};

struct ZygiskModule {
    void onLoad(void *env) { entry.fn(&api, env); }

    void preAppSpecialize(AppSpecializeArgs_v5 *args) const;
    void postAppSpecialize(const AppSpecializeArgs_v5 *args) const;
    void preServerSpecialize(ServerSpecializeArgs_v1 *args) const;
    void postServerSpecialize(const ServerSpecializeArgs_v1 *args) const;

    bool valid() const;
    int connectCompanion() const;
    int getModuleDir() const;
    void setOption(zygisk::Option opt);
    static uint32_t getFlags();
    bool tryUnload();
    // True if this module was loaded by the system linker (fallback path) and
    // therefore left a trace in solist that must be scrubbed.
    bool loadedBySystem() const;
    void clearApi() { memset(&api, 0, sizeof(api)); }
    int getId() const { return id; }

    ZygiskModule(int id, void *handle, void *entry);

    static bool RegisterModuleImpl(ApiTable *api, long *module);

private:
    const int id;
    bool unload = false;

    void *handle;
    union {
        void *const ptr;
        void (*const fn)(void *, void *);
    } entry;

    ApiTable api;

    union {
        long *api_version;
        module_abi_v1 *v1;
    } mod;
};

extern ZygiskContext *g_ctx;
extern HookContext *g_hook;
extern int (*old_fork)(void);

enum : uint32_t {
    POST_SPECIALIZE = (1u << 0),
    APP_FORK_AND_SPECIALIZE = (1u << 1),
    APP_SPECIALIZE = (1u << 2),
    SERVER_FORK_AND_SPECIALIZE = (1u << 3),
    DO_REVERT_UNMOUNT = (1u << 4),
    SKIP_CLOSE_LOG_PIPE = (1u << 5),
    MOUNT_NS_UPDATED = (1u << 6),
    IS_CHILD_ZYGOTE = (1u << 7),
    DO_FORCE_UNMOUNT = (1u << 8),
};

#define DCL_PRE_POST(name)                                                                         \
    void name##_pre();                                                                             \
    void name##_post();

struct ZygiskContext {
    JNIEnv *env;
    union {
        void *ptr;
        AppSpecializeArgs_v5 *app;
        ServerSpecializeArgs_v1 *server;
    } args;

    const char *process = nullptr;
    char process_buf[256]{};
    std::list<ZygiskModule> modules;

    pid_t pid;
    bool child_process;
    bool fork_attempted;
    int fork_errno;
    int saved_fdsan_level = 0;
    bool fdsan_saved = false;
    bool fdsan_disabled = false;
    uint32_t flags;
    uint32_t info_flags;
    size_t extra_system_loaded = 0;
    size_t extra_system_unloaded = 0;
    std::vector<bool> allowed_fds;
    std::vector<int> exempted_fds;

    struct RegisterInfo {
        regex_t regex;
        std::string symbol;
        void *callback;
        void **backup;
    };

    struct IgnoreInfo {
        regex_t regex;
        std::string symbol;
    };

    pthread_mutex_t hook_info_lock;
    std::vector<RegisterInfo> register_info;
    std::vector<IgnoreInfo> ignore_info;

    ZygiskContext(JNIEnv *env, void *args);
    ~ZygiskContext();

    void capture_process_name();
    void run_modules_pre();
    void run_modules_post();
    DCL_PRE_POST(fork)
    DCL_PRE_POST(app_specialize)
    DCL_PRE_POST(server_specialize)
    DCL_PRE_POST(nativeForkAndSpecialize)
    DCL_PRE_POST(nativeSpecializeAppProcess)
    DCL_PRE_POST(nativeForkSystemServer)

    void sanitize_fds();
    void restore_fdsan() noexcept;
    bool exempt_fd(int fd);
    bool can_exempt_fd() const;
    [[nodiscard]] bool is_child() const noexcept { return child_process; }
    [[nodiscard]] bool has_flag(uint32_t flag) const noexcept { return (flags & flag) != 0; }

    // Compatibility shim
    void plt_hook_register(const char *regex, const char *symbol, void *fn, void **backup);
    void plt_hook_exclude(const char *regex, const char *symbol);
    void plt_hook_process_regex(const std::vector<lsplt::MapInfo> &maps);

    bool plt_hook_commit();

    [[nodiscard]] static bool switch_to_clean_mount_namespace(bool is_child_zygote);
};

std::vector<lsplt::MapInfo> scan_map_infos();
void wipe_map_infos(std::vector<lsplt::MapInfo> &maps) noexcept;
std::vector<lsplt::MapInfo> scan_target_map_infos(
    std::initializer_list<std::string_view> path_suffixes);
bool find_main_stack_bounds(uintptr_t *out_start, uintptr_t *out_end);
bool is_samsung_b_zygote() noexcept;

#undef DCL_PRE_POST

using JNIMethods = std::span<JNINativeMethod>;

struct HookContext {
    class ScopedZygoteMountInit {
    public:
        ScopedZygoteMountInit() noexcept = default;
        explicit ScopedZygoteMountInit(HookContext *hook) noexcept;
        ~ScopedZygoteMountInit();

        ScopedZygoteMountInit(const ScopedZygoteMountInit &) = delete;
        ScopedZygoteMountInit &operator=(const ScopedZygoteMountInit &) = delete;
        ScopedZygoteMountInit(ScopedZygoteMountInit &&other) noexcept
            : hook_(std::exchange(other.hook_, nullptr)) {}
        ScopedZygoteMountInit &operator=(ScopedZygoteMountInit &&) = delete;

    private:
        HookContext *hook_ = nullptr;
    };

    [[nodiscard]] ScopedZygoteMountInit enter_zygote_mount_init() noexcept;

#include "jni_hooks.hpp"

    // std::array<JNINativeMethod> zygote_methods
    void *start_addr = nullptr;
    size_t block_size = 0;
    bool should_spoof_maps = false;
    bool anonymous_memory_enabled = false;
    bool should_unmap = false;
    // Set once the child teardown is due; kept independent of should_unmap ("safe to
    // musttail munmap"), which a failed restore step can clear.
    bool teardown_armed = false;
    bool linker_trace_cleaned = false;
    bool skip_hooking_unloader = false;
    bool unloader_hooked = false;
    bool unloader_attempted = false;
    bool zygote_jni_hooked = false;
    bool natives_stuck = false;
    bool mount_ns_cached = false;
    bool mount_ns_post_preload_checked = false;
    bool cfi_shadow_cached = false;
    bool zygote_text_hooked = false;
    // True once the .text detour path was taken: restore must never fall back to
    // RegisterNatives after this point.
    bool zygote_text_hook_used = false;
    uint32_t zygote_mount_init_depth = 0;
    UniqueFd unshare_lock_fd;
    uintptr_t zygote_text_orig = 0;
    uintptr_t zygote_text_backup = 0;
    size_t zygote_text_size = 0;
    int zygote_text_orig_prot = 0;
    uintptr_t zygote_text_tramp_base = 0;
    std::array<uintptr_t, 8> zygote_text_patch_addrs{};
    std::array<void *, 8> zygote_text_orig_fns{};
    std::array<uint32_t, 8> zygote_text_patch_idx{};
    size_t zygote_text_patch_count = 0;
    std::vector<lsplt::MapInfo> cached_map_infos = {};
    std::vector<std::tuple<dev_t, ino_t, const char *, void **>> plt_backup;

    HookContext(void *start_addr, size_t block_size);
    ~HookContext();

    [[nodiscard]] bool in_zygote_mount_init() const noexcept {
        return zygote_mount_init_depth > 0;
    }
    [[nodiscard]] bool cache_clean_mount_namespace(bool force_recheck = false);
    void acquire_unshare_lock();
    void release_unshare_lock();

    bool hook_plt();
    bool hook_unloader();
    void restore_plt_hook();
    void restore_android_runtime_plt_hooks();
    bool hook_zygote_jni();
    void restore_zygote_hook(JNIEnv *env);
    bool restore_zygote_text_hook() noexcept;
    void hook_jni_methods(JNIEnv *env, const char *clz, JNIMethods methods);

private:
    void register_hook(dev_t dev, ino_t inode, const char *symbol, void *new_func, void **old_func);
};
