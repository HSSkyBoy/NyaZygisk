// Test module exercised by runner.cpp through both the system linker and the
// custom linker. Deliberately touches the features the loader must get right:
// relative relocations (the big pointer table), symbol-based relocations into
// libc (NEEDED resolution), constructor/destructor ordering, C++ exceptions
// (unwinder inside the module calling our interposed dl_iterate_phdr), weak
// undefined symbols, and self-identification via dladdr.
#include <dlfcn.h>
#include <link.h>
#include <sys/auxv.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

extern "C" {

// --- basic + symbol relocation into libc ---------------------------------
int tl_get42() { return 42; }

int tl_strlen_of(const char* s) { return static_cast<int>(strlen(s)); }

// --- relative relocations: a table of pointers into our own code ----------
static int a() { return 1; }
static int b() { return 2; }
static int c() { return 4; }
using Fn = int (*)();
// Each entry needs a RELATIVE (or RELR) relocation; forces the relocator to
// patch many slots with load_bias.
Fn tl_table[] = {a, b, c, a, b, c, a, b, c, a, b, c, a, b, c, a};
int tl_table_sum() {
    int s = 0;
    for (Fn f : tl_table) s += f();
    return s;  // 3*(1+2+4)+1 = 22
}

// --- constructor / destructor ordering ------------------------------------
static std::string g_order;
struct Ctor1 {
    Ctor1() { g_order += "1"; }
    ~Ctor1() { g_order += "~1"; }
};
struct Ctor2 {
    Ctor2() { g_order += "2"; }
    ~Ctor2() { g_order += "~2"; }
};
static Ctor1 g1;
static Ctor2 g2;
const char* tl_ctor_order() { return g_order.c_str(); }

// --- destructor execution on unload ---------------------------------------
// Static-object dtors are registered via __cxa_atexit(&__dso_handle) at
// construction and only run when __on_dlclose (in .fini_array) calls
// __cxa_finalize. They report through a host-provided callback so the runner
// can observe them AFTER the module is closed (the write happens before munmap).
static void (*g_dtor_cb)(int) = nullptr;
void tl_set_dtor_cb(void (*cb)(int)) { g_dtor_cb = cb; }
struct DtorProbe {
    int id;
    explicit DtorProbe(int i) : id(i) {}
    ~DtorProbe() {
        if (g_dtor_cb) g_dtor_cb(id);
    }
};
static DtorProbe g_probe_a(1);
static DtorProbe g_probe_b(2);

// --- C++ exceptions (unwinding must find our eh_frame) --------------------
int tl_throw_catch() {
    try {
        throw 123;
    } catch (int v) {
        return v == 123 ? 7 : -1;
    }
    return -2;
}

// Verify that g_images is populated BEFORE .init_array runs, so both dladdr(self)
// and C++ exception unwinding (dl_iterate_phdr) work inside static constructors.
static int g_ctor_interpose_ok = 0;
struct CtorInterposeProbe {
    CtorInterposeProbe() {
        Dl_info info{};
        bool dladdr_ok = dladdr(reinterpret_cast<void*>(&tl_get42), &info) != 0 &&
                         info.dli_sname != nullptr && strcmp(info.dli_sname, "tl_get42") == 0;
        bool exc_ok = tl_throw_catch() == 7;
        g_ctor_interpose_ok = (dladdr_ok && exc_ok) ? 1 : -1;
    }
};
static CtorInterposeProbe g_ctor_interpose_probe;
int tl_ctor_interpose_ok() { return g_ctor_interpose_ok; }

// --- weak undefined symbol -------------------------------------------------
// Resolves to nullptr when absent; the loader must leave it 0, not fail.
__attribute__((weak)) extern void tl_missing_weak(void);
void* tl_weak_addr() { return reinterpret_cast<void*>(&tl_missing_weak); }

// --- IFUNC ----------------------------------------------------------------
// tl_ifunc is a GNU indirect function: its resolver returns the real impl's
// address at load time. An internal call exercises the reloc-time path
// (IRELATIVE or a symbol reloc into an STT_GNU_IFUNC); a dlsym of tl_ifunc
// exercises Symbol()'s ifunc handling. Both must land on the impl (111).
extern "C" int tl_ifunc_impl() { return 111; }
extern "C" void* tl_ifunc_resolver() { return reinterpret_cast<void*>(&tl_ifunc_impl); }
extern "C" int tl_ifunc(void) __attribute__((ifunc("tl_ifunc_resolver")));
int tl_call_ifunc() { return tl_ifunc(); }

// --- dladdr self lookup (goes through our interpose in the custom case) ----
const char* tl_who_am_i() {
    Dl_info info;
    memset(&info, 0, sizeof(info));
    if (dladdr(reinterpret_cast<void*>(&tl_get42), &info) && info.dli_fname) {
        return info.dli_fname;
    }
    return "(none)";
}

// dladdr reverse symbol lookup: the name for &tl_get42 should be "tl_get42".
const char* tl_who_sym() {
    Dl_info info;
    memset(&info, 0, sizeof(info));
    if (dladdr(reinterpret_cast<void*>(&tl_get42), &info) && info.dli_sname) {
        return info.dli_sname;
    }
    return "(none)";
}

// --- dl_iterate_phdr ordering and self-identification probes ---------------
// Mirrors the standard ZN module pattern for finding the host executable base:
// take the first phdr entry whose dlpi_addr != getauxval(AT_BASE).
uintptr_t tl_iterate_first_non_interp_addr() {
    struct Ctx {
        uintptr_t interp_base;
        uintptr_t found_addr;
    } ctx{static_cast<uintptr_t>(getauxval(AT_BASE)), 0};
    dl_iterate_phdr(
        [](dl_phdr_info* info, size_t, void* data) -> int {
            auto* c = static_cast<Ctx*>(data);
            if (static_cast<uintptr_t>(info->dlpi_addr) != c->interp_base) {
                c->found_addr = static_cast<uintptr_t>(info->dlpi_addr);
                return 1;
            }
            return 0;
        },
        &ctx);
    return ctx.found_addr;
}

static int FindSelfPhdr(const char** out_name) {
    struct Ctx {
        uintptr_t self_addr;
        int idx;
        int found_idx;
        const char* found_name;
    } ctx{reinterpret_cast<uintptr_t>(&tl_get42), 0, -1, "(none)"};
    dl_iterate_phdr(
        [](dl_phdr_info* info, size_t, void* data) -> int {
            auto* c = static_cast<Ctx*>(data);
            const int cur = c->idx++;
            for (size_t i = 0; i < info->dlpi_phnum; ++i) {
                if (info->dlpi_phdr[i].p_type != PT_LOAD) continue;
                uintptr_t start = static_cast<uintptr_t>(info->dlpi_addr + info->dlpi_phdr[i].p_vaddr);
                uintptr_t end = start + static_cast<uintptr_t>(info->dlpi_phdr[i].p_memsz);
                if (c->self_addr >= start && c->self_addr < end) {
                    c->found_idx = cur;
                    c->found_name = info->dlpi_name ? info->dlpi_name : "(null)";
                    return 1;
                }
            }
            return 0;
        },
        &ctx);
    if (out_name) *out_name = ctx.found_name;
    return ctx.found_idx;
}

int tl_iterate_self_index() { return FindSelfPhdr(nullptr); }

const char* tl_iterate_self_name() {
    const char* name = "(none)";
    FindSelfPhdr(&name);
    return name;
}

}  // extern "C"
