#pragma once

namespace zn {

// Scan /data/adb/modules/*/zn_modules.txt and load matching Zygisk Next modules
// `connect_retry` is the number of daemon connection attempts (1s apart).
void loadAllModules(unsigned char connect_retry = 1);

// Loads ZN modules for a non-zygote native service using pre-pushed config/FDs
// over `boot_fd` (received via SCM_RIGHTS without opening cp64/32.sock).
bool loadModulesFromBootstrapFd(int boot_fd);

// Returns true when any ZN module or ByteHook trampoline state requires libzygisk.so
// to remain mapped across app specialization.
bool hasResidentState();

}  // namespace zn
