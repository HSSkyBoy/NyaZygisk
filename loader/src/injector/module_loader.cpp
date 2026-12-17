#include "module_loader.hpp"

#include <dlfcn.h>

#include "dl.hpp"
#include "linker.hpp"
#include "logging.hpp"
#include "zygisk.hpp"

namespace modloader {

void *Dlopen(int memfd, const char *name, bool *via_system, const char *custom_name) {
    const char *linker_name =
        (custom_name != nullptr && custom_name[0] != '\0') ? custom_name : name;
    // Unless custom_linker=1 is in config.prop (via the WebUI), the experimental
    // loader is never invoked, not even attempted, so a module that
    // only fails on this device still has a plain android_dlopen_ext path with
    // none of the custom linker's code anywhere near it.
    if (is_custom_linker_enabled()) {
        // Map into anonymous memory (no memfd trace in /proc/self/maps) when the
        // device/config allows anonymous executable memory; otherwise map
        // file-backed from the memfd, matching the regular loader's behaviour where
        // execmem is denied.
        const bool anonymous = is_anonymous_memory_enabled();
        linker::LoadError err = linker::LoadError::kNone;
        if (void *h = linker::Dlopen(memfd, linker_name, anonymous, &err)) {
            *via_system = false;
            // bionic never registered this module in the CFI shadow; mark its range
            // unchecked so cross-DSO CFI calls that land in it (e.g. a hook) pass.
            auto *img = static_cast<linker::Image *>(h);
            register_cfi_unchecked(img->map_start(), img->size());
            LOGI("modloader: %s loaded by custom linker", linker_name ? linker_name : "(module)");
            return h;
        }

        if (err == linker::LoadError::kUnsupported) {
            LOGW("modloader: %s unsupported by custom linker, using system loader",
                 linker_name ? linker_name : "(module)");
        } else {
            LOGW("modloader: %s failed in custom linker, using system loader",
                 linker_name ? linker_name : "(module)");
        }
    } else {
        LOGV("modloader: custom linker disabled by config, using system loader for %s",
             linker_name ? linker_name : "(module)");
    }

    *via_system = true;
    return DlopenMem(memfd, RTLD_NOW, name);
}

void *Dlsym(void *handle, const char *name) {
    if (linker::IsOurHandle(handle)) return linker::Dlsym(handle, name);
    return dlsym(handle, name);
}

bool Dlclose(void *handle) {
    if (linker::IsOurHandle(handle)) return linker::Dlclose(handle);
    return dlclose(handle) == 0;
}

bool IsCustom(void *handle) { return linker::IsOurHandle(handle); }

bool HasLoadedImages() { return linker::HasLoadedImages(); }

void WithImagesLocked(void (*fn)(void *), void *arg) { linker::WithImagesLocked(fn, arg); }

}  // namespace modloader
