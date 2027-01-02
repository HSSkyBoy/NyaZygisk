#include "zn_loader.hpp"
#include "zn_api.hpp"
#include "zn_hook.hpp"
#include "logging.hpp"
#include "daemon.hpp"
#include "dl.hpp"
#include "module_loader.hpp"
#include "socket_utils.hpp"
#include "solist.hpp"
#include "zygisk.hpp"
#include "zygisk_next_api.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <unistd.h>

#include <atomic>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace zn {

namespace {

std::atomic<bool> g_zn_resident{false};

std::string getProcessPath() {
    char buf[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n <= 0) return {};
    buf[n] = '\0';
    std::string p(buf, static_cast<size_t>(n));
    // Strip the " (deleted)" suffix that the kernel appends when the
    // on-disk binary has been replaced (e.g. during system updates).
    constexpr std::string_view kDeleted = " (deleted)";
    if (p.size() > kDeleted.size() &&
        p.compare(p.size() - kDeleted.size(), kDeleted.size(), kDeleted) == 0) {
        p.resize(p.size() - kDeleted.size());
    }
    return p;
}

std::string getProcessName() {
    const std::string p = getProcessPath();
    const auto pos = p.rfind('/');
    return pos == std::string::npos ? p : p.substr(pos + 1);
}

int openThreadSockcreate(int flags) {
    int fd = open("/proc/thread-self/attr/sockcreate", flags | O_CLOEXEC);
    if (fd < 0) {
        const std::string fallback =
            "/proc/" + std::to_string(static_cast<long>(syscall(__NR_gettid))) + "/attr/sockcreate";
        fd = open(fallback.c_str(), flags | O_CLOEXEC);
    }
    return fd;
}

bool writeThreadSockcreate(const char* ctx) {
    const char* val = (ctx != nullptr && ctx[0] != '\0') ? ctx : "\n";
    const size_t len = (ctx != nullptr && ctx[0] != '\0') ? strlen(ctx) : 1;
    int fd = openThreadSockcreate(O_WRONLY);
    if (fd < 0) return false;
    ssize_t wrote = write(fd, val, len);
    close(fd);
    return wrote == static_cast<ssize_t>(len);
}

class ScopedSockCreate {
public:
    explicit ScopedSockCreate(const char* target_ctx) {
        int rfd = openThreadSockcreate(O_RDONLY);
        if (rfd >= 0) {
            char buf[256] = {};
            ssize_t n = read(rfd, buf, sizeof(buf) - 1);
            close(rfd);
            if (n > 0) {
                while (n > 0 && (buf[n - 1] == '\0' || buf[n - 1] == '\n')) {
                    --n;
                }
                saved_ctx_.assign(buf, static_cast<size_t>(n));
            }
        }
        active_ = writeThreadSockcreate(target_ctx);
        if (!active_) {
            LOGW("ZN: failed to set sockcreate to '%s' (errno=%d), using current context",
                 target_ctx ? target_ctx : "", errno);
        }
    }

    ~ScopedSockCreate() {
        if (active_) {
            const int saved_errno = errno;
            (void) writeThreadSockcreate(saved_ctx_.empty() ? nullptr : saved_ctx_.c_str());
            errno = saved_errno;
        }
    }

    ScopedSockCreate(const ScopedSockCreate&) = delete;
    ScopedSockCreate& operator=(const ScopedSockCreate&) = delete;

    [[nodiscard]] bool active() const noexcept { return active_; }

private:
    std::string saved_ctx_;
    bool active_ = false;
};

bool loadEntryCore(const zygiskd::ZnPlanEntry& entry, UniqueFd precreated_broker_fd,
                   bool report_to_daemon, bool* via_system, bool* unloaded_on_fail) {
    *via_system = false;
    *unloaded_on_fail = false;
    void* lib = modloader::Dlopen(entry.lib_fd.get(), kZnModuleMemfdName, via_system,
                                  entry.lib_path.c_str());
    if (!lib) {
        LOGE("ZN: load %s (fd %d) failed", entry.lib_path.c_str(), entry.lib_fd.get());
        if (report_to_daemon) zygiskd::ReportZnModule(entry.lib_path, false);
        return false;
    }

    auto* m = reinterpret_cast<ZygiskNextModule*>(modloader::Dlsym(lib, "zn_module"));
    if (!m || !m->onModuleLoaded) {
        LOGE("ZN: %s does not export zn_module", entry.lib_path.c_str());
        *unloaded_on_fail = modloader::Dlclose(lib);
        if (report_to_daemon) zygiskd::ReportZnModule(entry.lib_path, false);
        return false;
    }

    if (m->target_api_version < 1 || m->target_api_version > ZYGISK_NEXT_API_VERSION) {
        LOGW("ZN: %s requires API version %d, supported 1..%d", entry.lib_path.c_str(),
             m->target_api_version, ZYGISK_NEXT_API_VERSION);
        *unloaded_on_fail = modloader::Dlclose(lib);
        if (report_to_daemon) zygiskd::ReportZnModule(entry.lib_path, false);
        return false;
    }

    auto* handle = new ZnModuleHandle();
    handle->lib_path = entry.lib_path;
    handle->companion = entry.companion;
    handle->target_api_version = m->target_api_version;

    if (entry.companion && m->target_api_version < 3) {
        LOGW("ZN: module %s declares companion but targets API %d (< 3), skipping companion process",
             entry.lib_path.c_str(), m->target_api_version);
    } else if (entry.companion && m->target_api_version >= 3 && precreated_broker_fd.get() >= 0) {
        int raw = precreated_broker_fd.release();
        handle->companion_broker_fd = raw;
        LOGI("ZN: attached pre-registered companion broker fd=%d for %s", raw,
             entry.lib_path.c_str());
    } else if (entry.companion && m->target_api_version >= 3 && zn::isHyosRuntime()) {
        // Specialized hyos_spawner children drop to an app UID and appdomain SELinux
        // context, where neither DAC nor SEPolicy allows connecting to cp64.sock.
        // Pre-create a zygote-labeled SOCK_DGRAM socketpair while still root/zygote
        // and inherit the client end across fork: stock AOSP appdomain policy allows
        // zygote:fd use + zygote:unix_dgram_socket write with zero extra sepolicy rules.
        int sv[2] = {-1, -1};
        int sp_rc = -1;
        bool used_zygote_ctx = false;
        {
            ScopedSockCreate sockcreate("u:r:zygote:s0");
            used_zygote_ctx = sockcreate.active();
            sp_rc = socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, sv);
        }
        if (sp_rc != 0 && used_zygote_ctx) {
            LOGW("ZN: HYOS socketpair in u:r:zygote:s0 failed (errno=%d), falling back to current context",
                 errno);
            sp_rc = socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, sv);
        }
        if (sp_rc == 0) {
            struct timeval tv{
                .tv_sec = 3,
                .tv_usec = 0,
            };
            setsockopt(sv[0], SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
            if (zygiskd::RegisterZnCompanionBroker(entry.lib_path, sv[1])) {
                handle->companion_broker_fd = sv[0];
                LOGI("ZN: registered HYOS companion broker fd=%d for %s", sv[0],
                     entry.lib_path.c_str());
            } else {
                LOGW("ZN: failed to register HYOS companion broker for %s",
                     entry.lib_path.c_str());
                close(sv[0]);
            }
            close(sv[1]);
        } else {
            PLOGE("ZN: socketpair for HYOS companion broker");
        }
    }

    const ZygiskNextAPI* api = getApiForVersion(m->target_api_version);
    g_zn_resident.store(true, std::memory_order_release);

    LOGI("ZN: loading module %s (companion=%s, api=%d)", entry.lib_path.c_str(),
         entry.companion ? "yes" : "no", m->target_api_version);
    m->onModuleLoaded(handle, api);
    if (report_to_daemon) zygiskd::ReportZnModule(entry.lib_path, true);
    return true;
}

}  // namespace

// Boundary note: ZN modules are loaded pre-fork in Zygote (or in hyos_spawner) and
// retain a raw pointer to our ZygiskNextAPI vtable inside libzygisk.so for the lifetime
// of the child process. Even if a ZN module temporarily unhooks every PLT/inline entry,
// it may still invoke api->pltHook / api->connectCompanion from a background thread at
// any time, so g_zn_resident must keep libzygisk.so mapped to prevent UAF. When no ZN
// module was loaded (e.g. Denylist / Excluded app on a pure-Zygisk setup), both flags
// stay false and libzygisk.so unmaps cleanly with zero residual VMAs.
bool hasResidentState() {
    return g_zn_resident.load(std::memory_order_acquire) || zn::hook::hasActiveHooks();
}

void loadAllModules(unsigned char connect_retry) {
    const std::string proc_name = getProcessName();
    const std::string proc_path = getProcessPath();
    LOGI("ZN: requesting boot plan for pid %d (name=%s, path=%s)", getpid(),
         proc_name.c_str(), proc_path.c_str());

    auto plan = zygiskd::GetZnPlan(proc_name, proc_path, connect_retry);
    LOGI("ZN: received %zu module(s) from daemon", plan.size());

    size_t system_loaded = 0;
    size_t system_unloaded = 0;
    const bool anon_mem = is_anonymous_memory_enabled();
    for (const auto& entry : plan) {
        if (entry.lib_fd.get() < 0) continue;
        bool via_system = false;
        bool unloaded_on_fail = false;
        if (loadEntryCore(entry, UniqueFd{}, true, &via_system, &unloaded_on_fail)) {
            if (via_system) {
                system_loaded++;
                if (anon_mem) {
                    spoof_fd_maps(entry.lib_fd.get(), /*private_only=*/true);
                }
            }
        } else if (via_system) {
            system_loaded++;
            if (unloaded_on_fail) system_unloaded++;
        }
    }

    // Batch the cleanup after the whole plan is processed, same as the regular Zygisk
    // module path does once for every module instead of per-module. Custom-linker
    // modules leave no memfd mapping and no solist entry, so only scrub when at least
    // one module fell back to the system loader.
    if (system_loaded > 0) {
        clean_linker_trace(kZnModuleMemfdName, system_loaded, system_unloaded, /*unload_soinfo=*/true);
        if (system_unloaded > 0) {
            clean_libc_trace();
        }
    }
}

bool loadModulesFromBootstrapFd(int boot_fd) {
    if (boot_fd < 0) return false;

    struct timeval tv{
        .tv_sec = 5,
        .tv_usec = 0,
    };
    setsockopt(boot_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(boot_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    uint8_t header[3] = {};
    if (socket_utils::xread(boot_fd, header, sizeof(header)) != static_cast<ssize_t>(sizeof(header))) {
        LOGE("ZN bootstrap: failed to read config header");
        return false;
    }
    const bool anon_mem = header[0] != 0;
    const bool custom_linker = header[1] != 0;
    zn::hook::PltEngine engine = zn::hook::PltEngine::kYukiPlt;
    if (header[2] == 2) {
        engine = zn::hook::PltEngine::kLsplt;
    } else if (header[2] == 1) {
        engine = zn::hook::PltEngine::kByteHook;
    }
    set_config_overrides(anon_mem, custom_linker, static_cast<int>(engine));
    zn::hook::setPltEngine(engine);

    size_t count = socket_utils::read_usize(boot_fd);
    if (count == 0 || count > 256) {
        LOGW("ZN bootstrap: invalid/empty module count %zu", count);
        return false;
    }

    struct BootItem {
        zygiskd::ZnPlanEntry entry;
        UniqueFd broker_fd;
    };
    std::vector<BootItem> items;
    items.reserve(count);

    for (size_t i = 0; i < count; ++i) {
        std::string lib_path = socket_utils::read_string(boot_fd);
        if (lib_path.empty()) {
            LOGE("ZN bootstrap: failed to read lib_path for module %zu/%zu", i, count);
            break;
        }
        uint8_t companion = socket_utils::read_u8(boot_fd);
        int lib_fd = socket_utils::recv_fd(boot_fd);
        int broker_fd = -1;
        if (companion && lib_fd >= 0) {
            uint8_t has_broker = socket_utils::read_u8(boot_fd);
            if (has_broker) {
                broker_fd = socket_utils::recv_fd(boot_fd);
            }
        }
        if (lib_fd < 0) {
            LOGE("ZN bootstrap: failed to receive lib_fd for %s", lib_path.c_str());
            if (broker_fd >= 0) close(broker_fd);
            break;
        }
        BootItem item;
        item.entry = zygiskd::ZnPlanEntry(std::move(lib_path), companion != 0, lib_fd);
        item.broker_fd = UniqueFd(broker_fd);
        items.push_back(std::move(item));
    }

    size_t system_loaded = 0;
    size_t system_unloaded = 0;
    std::vector<std::pair<std::string, bool>> reports;
    reports.reserve(items.size());

    for (auto& item : items) {
        bool via_system = false;
        bool unloaded_on_fail = false;
        bool loaded = loadEntryCore(item.entry, std::move(item.broker_fd), false, &via_system,
                                    &unloaded_on_fail);
        reports.emplace_back(item.entry.lib_path, loaded);
        if (loaded) {
            if (via_system) {
                system_loaded++;
                if (anon_mem) {
                    spoof_fd_maps(item.entry.lib_fd.get(), /*private_only=*/true);
                }
            }
        } else if (via_system) {
            system_loaded++;
            if (unloaded_on_fail) system_unloaded++;
        }
    }

    for (const auto& [path, loaded] : reports) {
        if (!socket_utils::write_string(boot_fd, path) ||
            !socket_utils::write_u8(boot_fd, loaded ? 1 : 0)) {
            break;
        }
    }

    if (system_loaded > 0) {
        // Staged file FDs may record either kZnModuleMemfdName or ".../zn_libs/...".
        // Always scrub both patterns (never short-circuit) so mixed batches leave no traces.
        const bool dropped_memfd = Linker::dropSoPath(kZnModuleMemfdName, true);
        const bool dropped_staged = Linker::dropSoPath("zn_libs", true);
        const bool dropped = dropped_memfd || dropped_staged;
        Linker::resetCounters(system_loaded, dropped ? system_loaded : system_unloaded);
        if (system_unloaded > 0) {
            clean_libc_trace();
        }
    }
    return true;
}

}  // namespace zn
