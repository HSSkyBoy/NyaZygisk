#pragma once

#include <string_view>

namespace zn {

inline bool isHyosSpawnerName(std::string_view name) noexcept {
    return name.empty() || name == "usap64" || name == "usap32" ||
           name == "hyos_spawner" || name.ends_with("/hyos_spawner");
}

// Selects the most accurate process name for a newly specialized HyperOS app child.
// - `cmdline`: argv[0] from /proc/self/cmdline (empty if unreadable).
// - `captured`: name captured from pthread_setname_np() in the child (up to 15 chars,
//   empty if not observed).
// - `comm`: current thread name from prctl(PR_GET_NAME) (empty if unreadable).
// - `package_name`: package name passed to selinux_android_setcontext().
inline std::string_view selectHyosProcessName(std::string_view cmdline, std::string_view captured,
                                              std::string_view comm,
                                              std::string_view package_name) noexcept {
    // Only trust /proc/self/cmdline when it is not a spawner name and either no
    // child pthread_setname_np was captured or cmdline agrees with its trailing suffix
    // (rejects stale/inherited parent cmdlines that disagree with the child's name).
    if (!isHyosSpawnerName(cmdline) && (captured.empty() || cmdline.ends_with(captured))) {
        return cmdline;
    }

    if (!isHyosSpawnerName(captured)) {
        // pthread_setname_np is capped at 15 chars (TASK_COMM_LEN - 1) and hyos_spawner
        // passes the trailing 15 chars (e.g. "m.miui.weather2" for "com.miui.weather2").
        if (captured.size() == 15 && package_name.size() > 15 &&
            package_name.ends_with(captured)) {
            return package_name;
        }
        return captured;
    }

    if (!isHyosSpawnerName(comm)) {
        if (comm.size() == 15 && package_name.size() > 15 && package_name.ends_with(comm)) {
            return package_name;
        }
        return comm;
    }

    if (!package_name.empty()) {
        return package_name;
    }
    return "hyos_app";
}

}  // namespace zn
