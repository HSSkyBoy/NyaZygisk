// Exercises zn::hook::pltHook() against a real dlopen'd shared library (test_lib.so)
// across YukiPLT, LSPlt, and ByteHook backends:
//   1. Single-module PLT hook + unhook allocates ZERO StubPool slabs (no anonymous
//      RX/RW stub pages) and restores hasActiveHooks() to false.
//   2. A second module hooking the same (dev, inode, symbol) lazily upgrades to a
//      W^X StubPool chain (1 RX page + 1 RW page, zero RWX mappings).
//   3. Both LIFO unhooking (M2 then M1) and out-of-order unhooking (M1 then M2)
//      preserve intact call routing and restore the original GOT slot cleanly.
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>

#include <string>

#include <bytehook.h>
#include <lsplt.hpp>

#include "zn_hook.hpp"

namespace {

int g_failures = 0;

void Check(const char* what, bool ok) {
    printf("  [%s] %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok) g_failures++;
}

bool HasAnyRwxMapping() {
    FILE* fp = fopen("/proc/self/maps", "re");
    if (!fp) return false;
    char line[512];
    bool rwx = false;
    while (fgets(line, sizeof(line), fp)) {
        unsigned long lo = 0, hi = 0;
        char perms[5] = {};
        if (sscanf(line, "%lx-%lx %4s", &lo, &hi, perms) != 3) continue;
        if (perms[1] == 'w' && perms[2] == 'x') {
            rwx = true;
            break;
        }
    }
    fclose(fp);
    return rwx;
}

// Minimal deterministic ByteHook shim backed by LSPlt so the standalone chroot
// test can exercise zn_hook.cpp's ByteHook single-hook, unhook, and multi-module
// LSPlt handoff paths without needing ByteHook's full Android shadowhook runtime.
struct MockBhRecord {
    dev_t dev = 0;
    ino_t inode = 0;
    std::string sym;
    void* orig = nullptr;
};

int g_mock_bh_unhook_calls = 0;

bool FindInodeByPath(const char* path, dev_t* dev_out, ino_t* inode_out) {
    FILE* fp = fopen("/proc/self/maps", "re");
    if (!fp) return false;
    char line[512];
    bool found = false;
    while (fgets(line, sizeof(line), fp)) {
        if (strstr(line, path) == nullptr) continue;
        unsigned int maj = 0, min = 0;
        unsigned long ino = 0;
        if (sscanf(line, "%*x-%*x %*4s %*x %x:%x %lu", &maj, &min, &ino) == 3 && ino != 0) {
            *dev_out = makedev(maj, min);
            *inode_out = static_cast<ino_t>(ino);
            found = true;
            break;
        }
    }
    fclose(fp);
    return found;
}

}  // namespace

extern "C" {

int bytehook_init(int, bool) { return 0; }

bytehook_stub_t bytehook_hook_single(const char* caller_path_name, const char*,
                                     const char* sym_name, void* new_func,
                                     bytehook_hooked_t hooked, void* hooked_arg) {
    dev_t dev = 0;
    ino_t inode = 0;
    if (!caller_path_name || !sym_name || !FindInodeByPath(caller_path_name, &dev, &inode)) {
        return nullptr;
    }
    void* backup = nullptr;
    if (!lsplt::RegisterHook(dev, inode, sym_name, new_func, &backup) || !lsplt::CommitHook() ||
        backup == nullptr) {
        return nullptr;
    }
    auto* rec = new MockBhRecord{dev, inode, sym_name, backup};
    if (hooked) {
        hooked(rec, BYTEHOOK_STATUS_CODE_ORIG_ADDR, caller_path_name, sym_name, new_func, backup,
               hooked_arg);
        hooked(rec, BYTEHOOK_STATUS_CODE_OK, caller_path_name, sym_name, new_func, backup,
               hooked_arg);
    }
    return rec;
}

int bytehook_unhook(bytehook_stub_t stub) {
    if (!stub) return -1;
    ++g_mock_bh_unhook_calls;
    auto* rec = static_cast<MockBhRecord*>(stub);
    bool ok = lsplt::RegisterHook(rec->dev, rec->inode, rec->sym.c_str(), rec->orig, nullptr) &&
              lsplt::CommitHook();
    delete rec;
    return ok ? 0 : -1;
}

}  // extern "C"

namespace {

using StrlenFn = size_t (*)(const char*);
StrlenFn g_orig_m1 = nullptr;
StrlenFn g_orig_m2 = nullptr;

size_t HookM1(const char* s) { return g_orig_m1(s) + 10; }
size_t HookM2(const char* s) { return g_orig_m2(s) + 100; }

void ExerciseBackend(const char* label, zn::hook::PltEngine engine, void* lib_base,
                     int (*call_strlen)(const char*), bool expect_zero_slabs_on_single,
                     bool expect_clean_active_flag) {
    printf("== PLT hook lifecycle (%s)\n", label);
    zn::hook::setPltEngine(engine);

    Check("baseline tl_strlen_of(\"abcd\") == 4", call_strlen("abcd") == 4);

    // 1. Single-module hook + unhook: must not allocate any StubPool slab.
    const size_t slabs_before = zn::hook::getStubSlabCount();
    g_orig_m1 = nullptr;
    bool ok = zn::hook::pltHook(lib_base, "strlen", reinterpret_cast<void*>(&HookM1),
                                reinterpret_cast<void**>(&g_orig_m1));
    Check("single-module hook succeeds", ok && g_orig_m1 != nullptr);
    Check("single-module hook routes call (+10)", call_strlen("abcd") == 14);
    if (expect_zero_slabs_on_single) {
        Check("single-module hook allocates 0 StubPool slabs",
              zn::hook::getStubSlabCount() == 0);
    } else {
        Check("single-module hook allocates no extra StubPool slabs",
              zn::hook::getStubSlabCount() == slabs_before);
    }
    Check("hasActiveHooks() is true while hooked", zn::hook::hasActiveHooks());

    ok = zn::hook::pltHook(lib_base, "strlen", reinterpret_cast<void*>(g_orig_m1), nullptr);
    Check("single-module unhook succeeds", ok);
    Check("single-module unhook restores original result", call_strlen("abcd") == 4);
    if (expect_clean_active_flag) {
        Check("hasActiveHooks() returns false after unhook", !zn::hook::hasActiveHooks());
    }

    // 2. Two-module hook + LIFO unhook (M2 then M1).
    g_orig_m1 = nullptr;
    g_orig_m2 = nullptr;
    ok = zn::hook::pltHook(lib_base, "strlen", reinterpret_cast<void*>(&HookM1),
                           reinterpret_cast<void**>(&g_orig_m1));
    Check("LIFO chain: M1 hook succeeds", ok);
    ok = zn::hook::pltHook(lib_base, "strlen", reinterpret_cast<void*>(&HookM2),
                           reinterpret_cast<void**>(&g_orig_m2));
    Check("LIFO chain: M2 hook lazily upgrades to StubPool",
          ok && zn::hook::getStubSlabCount() >= 1);
    Check("StubPool slab maintains strict W^X (zero RWX mappings)", !HasAnyRwxMapping());
    Check("LIFO chain: both M2 and M1 run (+110)", call_strlen("abcd") == 114);

    ok = zn::hook::pltHook(lib_base, "strlen", reinterpret_cast<void*>(g_orig_m2), nullptr);
    Check("LIFO chain: unhook M2 first", ok && call_strlen("abcd") == 14);
    ok = zn::hook::pltHook(lib_base, "strlen", reinterpret_cast<void*>(g_orig_m1), nullptr);
    Check("LIFO chain: unhook M1 restores baseline", ok && call_strlen("abcd") == 4);

    // 3. Two-module hook + OUT-OF-ORDER unhook (M1 unhooks while M2 stays active!).
    const int bh_unhooks_before_handoff = g_mock_bh_unhook_calls;
    g_orig_m1 = nullptr;
    g_orig_m2 = nullptr;
    ok = zn::hook::pltHook(lib_base, "strlen", reinterpret_cast<void*>(&HookM1),
                           reinterpret_cast<void**>(&g_orig_m1));
    ok = ok && zn::hook::pltHook(lib_base, "strlen", reinterpret_cast<void*>(&HookM2),
                                 reinterpret_cast<void**>(&g_orig_m2));
    Check("out-of-order chain: M1 + M2 installed", ok && call_strlen("abcd") == 114);
    if (engine == zn::hook::PltEngine::kByteHook) {
        Check("ByteHook -> LSPlt handoff did not prematurely invoke bytehook_unhook",
              g_mock_bh_unhook_calls == bh_unhooks_before_handoff);
    }

    ok = zn::hook::pltHook(lib_base, "strlen", reinterpret_cast<void*>(g_orig_m1), nullptr);
    Check("out-of-order chain: unhook M1 first leaves M2 active (+100)",
          ok && call_strlen("abcd") == 104);

    ok = zn::hook::pltHook(lib_base, "strlen", reinterpret_cast<void*>(g_orig_m2), nullptr);
    Check("out-of-order chain: unhook M2 restores baseline", ok && call_strlen("abcd") == 4);
    if (expect_clean_active_flag) {
        Check("hasActiveHooks() returns false after full chain teardown",
              !zn::hook::hasActiveHooks());
    }
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("usage: %s <test_lib.so>\n", argv[0]);
        return 2;
    }

    Check("initial getStubSlabCount() == 0", zn::hook::getStubSlabCount() == 0);
    Check("initial hasActiveHooks() == false", !zn::hook::hasActiveHooks());

    void* h = dlopen(argv[1], RTLD_NOW);
    if (!h) {
        printf("dlopen(%s) failed: %s\n", argv[1], dlerror());
        return 1;
    }
    auto call_strlen = reinterpret_cast<int (*)(const char*)>(dlsym(h, "tl_strlen_of"));
    auto sym_in_lib = dlsym(h, "tl_get42");
    Dl_info info{};
    if (!call_strlen || !sym_in_lib || dladdr(sym_in_lib, &info) == 0 || !info.dli_fbase) {
        printf("failed to resolve test_lib symbols/base\n");
        return 1;
    }

    // Run YukiPLT and LSPlt first while getStubSlabCount() == 0 and before ByteHook
    // initializes its sticky global state.
    ExerciseBackend("YukiPLT", zn::hook::PltEngine::kYukiPlt, info.dli_fbase, call_strlen,
                    /*expect_zero_slabs_on_single=*/true, /*expect_clean_active_flag=*/true);

    // StubPool now has 1 slab from the multi-module test above; LSPlt single-hook
    // still must not allocate a second slab, and hasActiveHooks() still clears.
    ExerciseBackend("LSPlt", zn::hook::PltEngine::kLsplt, info.dli_fbase, call_strlen,
                    /*expect_zero_slabs_on_single=*/false, /*expect_clean_active_flag=*/true);

    // Finally exercise ByteHook (whose init sets sticky resident state by design).
    ExerciseBackend("ByteHook", zn::hook::PltEngine::kByteHook, info.dli_fbase, call_strlen,
                    /*expect_zero_slabs_on_single=*/false, /*expect_clean_active_flag=*/false);
    Check("hasActiveHooks() stays true once ByteHook was initialized (UAF guard)",
          zn::hook::hasActiveHooks());

    dlclose(h);
    printf("\n%s (%d failure(s))\n", g_failures == 0 ? "ALL PASS" : "FAILURES", g_failures);
    return g_failures == 0 ? 0 : 1;
}
