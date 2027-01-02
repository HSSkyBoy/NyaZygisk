#include "system_server.hpp"

#include <dlfcn.h>
#include <jni.h>
#include <linux/capability.h>
#include <lsplt.hpp>
#include <pthread.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <vector>

#include "daemon.hpp"
#include "logging.hpp"
#include "module.hpp"
#include "obfuscated_string.hpp"

namespace {

/**
 * @brief RAII wrapper to safely obtain JNIEnv and manage thread attachment lifecycle.
 */
class JniAttachment {
public:
    JniAttachment() {
        using JNI_GetCreatedJavaVMs_t = jint (*)(JavaVM**, jsize, jsize*);

        // RTLD_DEFAULT searches the global scope, which already contains libart in a
        // running system_server, so there is no need to locate and dlopen it ourselves.
        auto get_vms =
            reinterpret_cast<JNI_GetCreatedJavaVMs_t>(dlsym(RTLD_DEFAULT, "JNI_GetCreatedJavaVMs"));

        if (!get_vms) {
            auto nativehelper_maps = scan_target_map_infos({"/libnativehelper.so"});
            for (const auto& map : nativehelper_maps) {
                if (!map.path.ends_with("/libnativehelper.so")) continue;
                void* h = dlopen(map.path.c_str(), RTLD_LAZY | RTLD_NOLOAD);
                if (!h) h = dlopen(map.path.c_str(), RTLD_LAZY);
                if (!h) {
                    LOGW("cannot dlopen %s: %s", map.path.c_str(), dlerror());
                    break;
                }
                get_vms = reinterpret_cast<JNI_GetCreatedJavaVMs_t>(
                    dlsym(h, "JNI_GetCreatedJavaVMs"));
                dlclose(h);
                break;
            }
            wipe_map_infos(nativehelper_maps);
        }

        if (!get_vms) {
            LOGE("failed to find JNI_GetCreatedJavaVMs in libart/libnativehelper");
            return;
        }

        jsize num_vms = 0;
        if (get_vms(&vm_, 1, &num_vms) != JNI_OK || num_vms == 0 || !vm_) {
            LOGE("failed to get created JavaVM");
            return;
        }

        jint env_res = vm_->GetEnv(reinterpret_cast<void**>(&env_), JNI_VERSION_1_6);
        if (env_res == JNI_EDETACHED) {
            LOGI("current thread is detached from JVM, attaching temporarily...");
            JavaVMAttachArgs args{JNI_VERSION_1_6, nullptr, nullptr};
            if (vm_->AttachCurrentThread(&env_, &args) == JNI_OK) {
                attached_ = true;
            } else {
                LOGE("failed to attach current thread to JavaVM");
                env_ = nullptr;
            }
        }
    }

    ~JniAttachment() {
        if (attached_ && vm_) {
            if (env_ && env_->ExceptionCheck()) {
                env_->ExceptionClear();
            }
            LOGV("detaching temporary injector thread from JVM");
            vm_->DetachCurrentThread();
        }
    }

    JniAttachment(const JniAttachment&) = delete;
    JniAttachment& operator=(const JniAttachment&) = delete;
    JniAttachment(JniAttachment&&) = delete;
    JniAttachment& operator=(JniAttachment&&) = delete;

    [[nodiscard]] JNIEnv* get_env() const noexcept { return env_; }

private:
    JavaVM* vm_ = nullptr;
    JNIEnv* env_ = nullptr;
    bool attached_ = false;
};

/**
 * @brief Retrieves current process capabilities and maps them to jlong.
 */
void fetch_capabilities(jlong& permitted, jlong& effective) {
    struct __user_cap_header_struct capheader;
    struct __user_cap_data_struct capdata[2];
    memset(&capheader, 0, sizeof(capheader));
    memset(&capdata, 0, sizeof(capdata));
    capheader.version = _LINUX_CAPABILITY_VERSION_3;  // 64-bit caps
    capheader.pid = 0;                                // Self

    if (syscall(__NR_capget, &capheader, &capdata) == 0) {
        permitted = (static_cast<jlong>(capdata[1].permitted) << 32) | capdata[0].permitted;
        effective = (static_cast<jlong>(capdata[1].effective) << 32) | capdata[0].effective;
    } else {
        LOGW("failed to read capabilities via capget, using 0");
        permitted = 0;
        effective = 0;
    }
}

/**
 * @brief Retrieves current supplementary groups and allocates a JNI IntArray.
 */
jintArray fetch_gids(JNIEnv* env) {
    auto alloc_empty = [env]() -> jintArray {
        jintArray empty = env->NewIntArray(0);
        if (!empty && env->ExceptionCheck()) {
            env->ExceptionClear();
        }
        return empty;
    };

    const int count = getgroups(0, nullptr);
    if (count <= 0) {
        return alloc_empty();
    }

    std::vector<gid_t> gids(static_cast<size_t>(count));
    const int actual = getgroups(count, gids.data());
    if (actual <= 0) {
        return alloc_empty();
    }

    const int n = std::min(actual, count);

    // Convert gid_t (usually 32-bit unsigned) to jint (32-bit signed)
    std::vector<jint> j_gids(static_cast<size_t>(n));
    for (int i = 0; i < n; ++i) {
        j_gids[static_cast<size_t>(i)] = static_cast<jint>(gids[static_cast<size_t>(i)]);
    }

    jintArray array = env->NewIntArray(n);
    if (!array) {
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
        }
        return nullptr;
    }
    env->SetIntArrayRegion(array, 0, n, j_gids.data());
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
    }
    return array;
}

void* run_system_server_hooks(void*) {
    LOGI("preparing to invoke modules for system_server");

    // 1. Initialize JVM Context via RAII
    JniAttachment jni;
    JNIEnv* env = jni.get_env();
    if (!env) {
        LOGE("aborting system_server specialization: failed to obtain JNIEnv");
        return nullptr;
    }

    // 2. Prepare JNI-compliant variables
    jint uid = static_cast<jint>(getuid());
    jint gid = static_cast<jint>(getgid());
    jintArray orig_gids = fetch_gids(env);
    jintArray gids = orig_gids;
    jint runtime_flags = RuntimeFlags::LATE_INJECT;
    jlong permitted_capabilities = 0;
    jlong effective_capabilities = 0;

    fetch_capabilities(permitted_capabilities, effective_capabilities);

    // 3. Construct the API contract using exact references
    ServerSpecializeArgs_v1 args(uid, gid, gids, runtime_flags, permitted_capabilities,
                                 effective_capabilities);
    ZygiskContext ctx(env, &args);
    ctx.child_process = true;

    // The daemon hands the Clean namespace snapshot to specializing apps, and takes it
    // from system_server before any module's preServerSpecialize mutates mounts.
    static_cast<void>(zygiskd::CacheMountNamespace(getpid(), /*capture_snapshot=*/false));

    // 4. Trigger the Zygisk API lifecycle
    auto clear_pending_exception = [env]() {
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
        }
    };
    clear_pending_exception();

    LOGV("triggering server_specialize_pre");
    ctx.flags |= SERVER_FORK_AND_SPECIALIZE;
    ctx.server_specialize_pre();
    clear_pending_exception();

    LOGV("triggering server_specialize_post");
    ctx.server_specialize_post();
    clear_pending_exception();

    {
        std::array<char, 256> tmp_path{};
        ScopedWipe wipe_tmp(tmp_path);
        if (zygiskd::GetTmpPath(tmp_path.data(), tmp_path.size()) > 0) {
            clean_linker_trace(tmp_path.data(), 1, 0, true);
        }
    }

    // 5. Clean up the local JNI reference to prevent memory leaks in the ART
    if (orig_gids) {
        env->DeleteLocalRef(orig_gids);
    }
    return nullptr;
}

}  // anonymous namespace

void trigger_system_server_hooks() {
    static std::atomic_flag g_triggered = ATOMIC_FLAG_INIT;
    if (g_triggered.test_and_set(std::memory_order_acq_rel)) {
        LOGW("system_server hooks already triggered, skipping duplicate invocation");
        return;
    }

    // On a fresh thread, never on the one the injector arrived on. That one is
    // system_server's main thread, interrupted by the tracer at an arbitrary point, and ART
    // still believes it is running the Java frame it was stopped in. Driving the module
    // lifecycle there leaves native frames and a moved stack pointer under that belief, and
    // the next garbage collection to visit the thread's roots walks a stack that no longer
    // describes it and dies on a null frame -- seconds later, far from the cause. It also
    // holds the main thread for as long as any module cares to block, and modules do block
    // here: waiting on a binder service is an ordinary thing for one to do.
    //
    // A thread of our own has none of that: ART attaches it the ordinary way, with a stack
    // it owns, and the hijacked thread is handed straight back to the tracer.
    pthread_t thread;
    int err = pthread_create(&thread, nullptr, run_system_server_hooks, nullptr);
    if (err != 0) {
        g_triggered.clear(std::memory_order_release);
        LOGE("failed to start the system_server hook thread: %s", strerror(err));
        return;
    }
    pthread_detach(thread);
}
