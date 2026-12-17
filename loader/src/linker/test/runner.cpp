// Host-side (chroot) harness that loads test_lib.so with the custom linker and
// checks each exported behaviour against the expected result. Also loads it via
// the system linker as a sanity baseline. Exits non-zero on any mismatch.
//
// Build + run via run.sh; not part of the shipped module.
#include <dlfcn.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/auxv.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

// MDWE ("Memory-Deny-Write-Execute", Linux 6.3+) lets a process forbid its own
// future mprotect(PROT_EXEC) on any mapping that was ever writable. Not all
// NDK sysroots define these yet.
#ifndef PR_SET_MDWE
#define PR_SET_MDWE 65
#endif
#ifndef PR_MDWE_REFUSE_EXEC_GAIN
#define PR_MDWE_REFUSE_EXEC_GAIN (1UL << 0)
#endif

#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "cfi.hpp"
#include "linker.hpp"

#ifdef SEGV_DIAG
static void SegvHandler(int, siginfo_t* si, void* uc) {
    auto* ctx = static_cast<ucontext_t*>(uc);
#if defined(__x86_64__)
    void* pc = reinterpret_cast<void*>(ctx->uc_mcontext.gregs[REG_RIP]);
#elif defined(__aarch64__)
    void* pc = reinterpret_cast<void*>(ctx->uc_mcontext.pc);
#else
    void* pc = nullptr;
#endif
    Dl_info info;
    memset(&info, 0, sizeof(info));
    const char* fn = dladdr(pc, &info) ? info.dli_fname : "?";
    fprintf(stderr, "SEGV pc=%p fault=%p sys_in=%s sys_base=%p\n", pc, si->si_addr, fn,
            info.dli_fbase);
    if (linker::Image* img = linker::FindImageByAddress(pc)) {
        fprintf(stderr, "  pc in custom %s base=%p off=%#lx\n", img->name().c_str(),
                reinterpret_cast<void*>(img->base()),
                (unsigned long) ((uintptr_t) pc - img->base()));
    }
    if (linker::Image* img = linker::FindImageByAddress(si->si_addr)) {
        fprintf(stderr, "  fault in custom %s base=%p off=%#lx\n", img->name().c_str(),
                reinterpret_cast<void*>(img->base()),
                (unsigned long) ((uintptr_t) si->si_addr - img->base()));
    }
    // Which mapping holds the faulting address?
    FILE* m = fopen("/proc/self/maps", "r");
    if (m) {
        char line[512];
        auto want = reinterpret_cast<uintptr_t>(si->si_addr);
        while (fgets(line, sizeof(line), m)) {
            uintptr_t lo, hi;
            if (sscanf(line, "%lx-%lx", &lo, &hi) == 2 && want >= lo && want < hi) {
                fprintf(stderr, "  maps: %s", line);
                break;
            }
        }
        fclose(m);
    }
    _exit(139);
}
static void InstallSegvHandler() {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = SegvHandler;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, nullptr);
}
#endif

namespace {

int g_failures = 0;

// Records the ids reported by the module's static-object destructors, so the
// runner can confirm they actually ran (and in reverse order) on Dlclose.
int g_dtor_seq[8];
int g_dtor_n = 0;
void DtorSink(int id) {
    if (g_dtor_n < 8) g_dtor_seq[g_dtor_n++] = id;
}

void Check(const char* what, bool ok, const char* detail = "") {
    printf("  [%s] %s %s\n", ok ? "PASS" : "FAIL", what, detail);
    if (!ok) g_failures++;
}

template <typename T>
T Sym(void* h, const char* name, bool custom) {
    return reinterpret_cast<T>(custom ? linker::Dlsym(h, name) : dlsym(h, name));
}

// Return the pathname column of the /proc/self/maps line covering `addr`,
// or "" if that VMA is anonymous (nameless). Used to prove the hiding path.
static std::string MapsPathAt(uintptr_t addr) {
    FILE* m = fopen("/proc/self/maps", "re");
    if (!m) return "";
    char line[512];
    std::string path;
    while (fgets(line, sizeof(line), m)) {
        unsigned long lo = 0, hi = 0;
        if (sscanf(line, "%lx-%lx", &lo, &hi) != 2) continue;
        if (addr < lo || addr >= hi) continue;
        // pathname is the 6th field; a '/' or '[' marks a named mapping.
        char* nl = strchr(line, '\n');
        if (nl) *nl = '\0';
        const char* p = line;
        int fields = 0;
        while (*p && fields < 5) {
            while (*p == ' ') p++;
            while (*p && *p != ' ') p++;
            fields++;
        }
        while (*p == ' ') p++;
        path = p;
        break;
    }
    fclose(m);
    return path;
}

int ExerciseCustom(const char* path, bool anonymous) {
    printf("== custom linker (%s): %s\n", anonymous ? "anonymous" : "file-backed", path);
    Check("HasLoadedImages false before Dlopen", !linker::HasLoadedImages());
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        printf("  cannot open %s\n", path);
        return 1;
    }
    static constexpr const char* kSyntheticModulePath =
        "/data/adb/modules/test_mod/zygisk/test_lib.so";
    linker::LoadError err = linker::LoadError::kNone;
    void* h = linker::Dlopen(fd, kSyntheticModulePath, anonymous, &err);
    close(fd);
    if (h == nullptr) {
        printf("  Dlopen failed (err=%d)\n", static_cast<int>(err));
        return 1;
    }
    Check("HasLoadedImages true while loaded", linker::HasLoadedImages());

    auto get42 = Sym<int (*)()>(h, "tl_get42", true);
    Check("tl_get42==42", get42 && get42() == 42);

    auto sum = Sym<int (*)()>(h, "tl_table_sum", true);
    Check("tl_table_sum==36 (relative relocs)", sum && sum() == 36);

    auto slen = Sym<int (*)(const char*)>(h, "tl_strlen_of", true);
    Check("tl_strlen_of (NEEDED libc)", slen && slen("hello") == 5);

    auto order = Sym<const char* (*)()>(h, "tl_ctor_order", true);
    Check("constructors ran in order", order && strcmp(order(), "12") == 0,
          order ? order() : "");

    auto ctor_interpose = Sym<int (*)()>(h, "tl_ctor_interpose_ok", true);
    Check("dladdr and exception unwind inside .init_array",
          ctor_interpose && ctor_interpose() == 1);

    auto thr = Sym<int (*)()>(h, "tl_throw_catch", true);
    Check("C++ exception unwinds via interpose", thr && thr() == 7);

    auto weak = Sym<void* (*)()>(h, "tl_weak_addr", true);
    Check("weak undefined resolves to 0", weak && weak() == nullptr);

    auto callif = Sym<int (*)()>(h, "tl_call_ifunc", true);
    Check("internal ifunc call resolves to impl", callif && callif() == 111);
    auto ifsym = Sym<int (*)()>(h, "tl_ifunc", true);
    Check("dlsym of ifunc resolves to impl", ifsym && ifsym() == 111);

    auto* img = static_cast<linker::Image*>(h);

    auto who = Sym<const char* (*)()>(h, "tl_who_am_i", true);
    Check("dladdr self reports exact module path",
          who && strcmp(who(), kSyntheticModulePath) == 0, who ? who() : "");
    auto whosym = Sym<const char* (*)()>(h, "tl_who_sym", true);
    Check("dladdr reverse-resolves the symbol name",
          whosym && strcmp(whosym(), "tl_get42") == 0, whosym ? whosym() : "");

    // dl_iterate_phdr ordering: system images (including somain) must appear
    // before custom-loaded modules so ZN modules looking for the host binary
    // base never grab their own load bias.
    uintptr_t host_first_addr = 0;
    {
        struct HostCtx {
            uintptr_t interp_base;
            uintptr_t found;
        } hctx{static_cast<uintptr_t>(getauxval(AT_BASE)), 0};
        dl_iterate_phdr(
            [](dl_phdr_info* info, size_t, void* data) -> int {
                auto* c = static_cast<HostCtx*>(data);
                if (static_cast<uintptr_t>(info->dlpi_addr) != c->interp_base) {
                    c->found = static_cast<uintptr_t>(info->dlpi_addr);
                    return 1;
                }
                return 0;
            },
            &hctx);
        host_first_addr = hctx.found;
    }
    auto first_addr = Sym<uintptr_t (*)()>(h, "tl_iterate_first_non_interp_addr", true);
    Check("dl_iterate_phdr visits host executable before custom module",
          first_addr && first_addr() == host_first_addr && first_addr() != img->base());
    auto self_idx = Sym<int (*)()>(h, "tl_iterate_self_index", true);
    Check("dl_iterate_phdr appends custom module after system objects",
          self_idx && self_idx() > 0);
    auto self_name = Sym<const char* (*)()>(h, "tl_iterate_self_name", true);
    Check("dl_iterate_phdr reports exact module path for custom image",
          self_name && strcmp(self_name(), kSyntheticModulePath) == 0,
          self_name ? self_name() : "");

    // Maps footprint: anonymous mode must leave no file/memfd name on the
    // module's mapping; file-backed mode shows the fd path.
    uintptr_t base = img->map_start();
    uintptr_t limit = base + img->size();
    std::string mpath = MapsPathAt(base);
    if (anonymous) {
        Check("anonymous: no path in maps", mpath.empty(), mpath.c_str());
    } else {
        Check("file-backed: path present in maps", !mpath.empty(), mpath.c_str());
    }

    // W^X invariant: across the entire mapped module span, no VMA may be
    // simultaneously writable and executable (unless the kernel page size
    // forced 4K-on-16K boundary sharing, which does not apply on 4K kernels or
    // 64K-aligned ELFs).
    {
        FILE* m = fopen("/proc/self/maps", "re");
        bool any_exec = false;
        bool any_rwx = false;
        if (m) {
            char line[512];
            while (fgets(line, sizeof(line), m)) {
                unsigned long lo = 0, hi = 0;
                char perms[5] = {};
                if (sscanf(line, "%lx-%lx %4s", &lo, &hi, perms) != 3) continue;
                if (hi <= base || lo >= limit) continue;
                if (perms[2] == 'x') any_exec = true;
                if (perms[1] == 'w' && perms[2] == 'x') any_rwx = true;
            }
            fclose(m);
        }
        const long pg = sysconf(_SC_PAGESIZE);
        Check("mapped module has executable segment", any_exec);
        if (pg <= 4096 || strstr(path, "64k") != nullptr) {
            Check("mapped module has zero RWX segments (strict W^X)", !any_rwx);
        }
    }

    // Arm the destructor probe, then close: the static dtors must run (via
    // __on_dlclose -> __cxa_finalize) in reverse construction order.
    auto set_cb = Sym<void (*)(void (*)(int))>(h, "tl_set_dtor_cb", true);
    if (set_cb) set_cb(DtorSink);
    g_dtor_n = 0;

    bool closed = linker::Dlclose(h);
    Check("Dlclose succeeds", closed);
    Check("HasLoadedImages false after Dlclose", !linker::HasLoadedImages());
    Check("static destructors ran in reverse order",
          g_dtor_n == 2 && g_dtor_seq[0] == 2 && g_dtor_seq[1] == 1);
    return 0;
}

// Mirror of mod_lib.cpp's exported ABI (leading fields only).
struct TestModuleAbi {
    long api_version;
    void (*onLoad)(void* api, void* env);
    int (*result)();
    int (*throw_catch)();
};

// B8 experiment: register a hidden module's .eh_frame FDEs with the process
// unwinder (libc.so __register_frame), so the external shared-libc++ unwinder
// can find them even though the module is not in solist. Walks the module's
// PT_GNU_EH_FRAME (.eh_frame_hdr) to locate .eh_frame, then __register_frame
// per FDE. Returns the number of FDEs registered.
int RegisterFrames(linker::Image* img) {
    static auto reg = reinterpret_cast<void (*)(const void*)>(dlsym(RTLD_DEFAULT, "__register_frame"));
    if (!reg) return -1;

    const ElfW(Phdr)* phdr = img->phdr();
    uintptr_t bias = img->base();
    const uint8_t* ehf = nullptr;
    for (size_t i = 0; i < img->phnum(); i++) {
        if (phdr[i].p_type == PT_GNU_EH_FRAME) {
            ehf = reinterpret_cast<const uint8_t*>(bias + phdr[i].p_vaddr);
            break;
        }
    }
    if (!ehf) return 0;

    // .eh_frame_hdr: version, eh_frame_ptr_enc, fde_count_enc, table_enc, then
    // the encoded eh_frame_ptr. Handle the encodings lld actually emits.
    uint8_t ptr_enc = ehf[1];
    const uint8_t* p = ehf + 4;
    uintptr_t eh_frame = 0;
    if (ptr_enc == 0x1b) {  // DW_EH_PE_pcrel | DW_EH_PE_sdata4
        int32_t v;
        memcpy(&v, p, 4);
        eh_frame = reinterpret_cast<uintptr_t>(p) + v;
    } else if (ptr_enc == 0x03) {  // DW_EH_PE_udata4 absolute
        uint32_t v;
        memcpy(&v, p, 4);
        eh_frame = v;
    } else if (ptr_enc == 0x00) {  // DW_EH_PE_absptr
        memcpy(&eh_frame, p, sizeof(eh_frame));
    } else {
        printf("  (unhandled eh_frame_ptr enc 0x%02x)\n", ptr_enc);
        return 0;
    }

    // Walk .eh_frame: each record is [u32 length][u32 CIE_id]...; length 0 ends;
    // CIE_id 0 => CIE, else => FDE (register it).
    auto* q = reinterpret_cast<const uint8_t*>(eh_frame);
    int n = 0;
    for (;;) {
        uint32_t len;
        memcpy(&len, q, 4);
        if (len == 0) break;
        if (len == 0xffffffffu) break;  // 64-bit length: not emitted here
        const uint8_t* record = q;
        uint32_t cie_id;
        memcpy(&cie_id, q + 4, 4);
        if (cie_id != 0) {
            reg(record);
            n++;
        }
        q += 4 + len;
    }
    return n;
}

// Load a module-shaped .so (exports zygisk_module_entry, links shared libc++)
// and drive its entry the way the real loader would, then verify its result.
int ExerciseModule(const char* path, bool anonymous) {
    printf("== module (%s): %s\n", anonymous ? "anonymous" : "file-backed", path);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        printf("  cannot open %s\n", path);
        return 1;
    }
    linker::LoadError err = linker::LoadError::kNone;
    void* h = linker::Dlopen(fd, "mod_lib.so", anonymous, &err);
    close(fd);
    if (h == nullptr) {
        printf("  Dlopen failed (err=%d)\n", static_cast<int>(err));
        g_failures++;
        return 1;
    }

    auto* abi = static_cast<TestModuleAbi*>(linker::Dlsym(h, "zygisk_module_entry"));
    Check("exports zygisk_module_entry", abi != nullptr);
    if (abi) {
        Check("entry api_version == 5", abi->api_version == 5);
        if (abi->onLoad) abi->onLoad(nullptr, nullptr);
        Check("onLoad vtable+STL+cross-DSO new/delete via shared libc++ (result 13)",
              abi->result && abi->result() == 13);

        // B8 (documented limitation): a C++ exception in a shared-libc++ module
        // needs the external unwinder to find this hidden module's FDEs.
        // __register_frame populates libunwind's FDE cache, but bionic's
        // exception path only consults it after dl_iterate_phdr/_dl_find_object
        // locates the module — which it cannot, since we are not in solist — so
        // the throw still terminates. Run it in a child so it does not kill the
        // runner. This guards the known behaviour: if the child ever catches
        // (exit 0), the limitation was fixed and this check flips to FAIL.
        pid_t pid = fork();
        if (pid == 0) {
            RegisterFrames(static_cast<linker::Image*>(h));
            int r = abi->throw_catch ? abi->throw_catch() : -99;
            _exit(r == 7 ? 0 : 1);
        }
        int st = 0;
        waitpid(pid, &st, 0);
        // "Caught" means the child exited cleanly with 0. Anything else (killed
        // by SIGABRT natively, or exit 134 when qemu-user translates that abort)
        // is the limitation holding. If this ever reports caught, the fix landed.
        bool caught = WIFEXITED(st) && WEXITSTATUS(st) == 0;
        Check("shared-libc++ exception not caught (known limitation)", !caught);
    }

    uintptr_t base = static_cast<linker::Image*>(h)->map_start();
    std::string mpath = MapsPathAt(base);
    if (anonymous) Check("module anonymous: no path in maps", mpath.empty(), mpath.c_str());

    Check("module Dlclose", linker::Dlclose(h));
    return 0;
}

int ExerciseSystem(const char* path) {
    printf("== system linker (baseline): %s\n", path);
    void* h = dlopen(path, RTLD_NOW);
    if (h == nullptr) {
        printf("  dlopen failed: %s\n", dlerror());
        return 1;
    }
    auto get42 = Sym<int (*)()>(h, "tl_get42", false);
    auto sum = Sym<int (*)()>(h, "tl_table_sum", false);
    auto thr = Sym<int (*)()>(h, "tl_throw_catch", false);
    Check("baseline get42/sum/throw",
          get42 && get42() == 42 && sum && sum() == 36 && thr && thr() == 7);
    dlclose(h);
    return 0;
}

// Unit test for the pure CFI-shadow slot logic (no live CFI runtime needed).
// A fake shadow buffer stands in for "[anon:cfi shadow]" covering address 0 up,
// so small synthetic module addresses index into the first few slots.
void TestCfiShadow() {
    printf("== cfi shadow slot logic\n");
    uint16_t shadow[8] = {0};
    auto start = reinterpret_cast<uintptr_t>(shadow);
    auto end = start + sizeof(shadow);

    // A real library already owns granule 2 (shadow value >= 2 encodes __cfi_check).
    shadow[2] = 7;

    // Module spanning granules 1..2 (base 256 KiB, size 512 KiB).
    uintptr_t base = 1u << linker::kCfiShadowGranularity;
    size_t size = 2u << linker::kCfiShadowGranularity;
    int changed = linker::CfiMarkUncheckedRange(start, end, base, size);

    Check("granule 1 (was invalid) -> unchecked", shadow[1] == linker::kCfiUncheckedShadow);
    Check("granule 2 (real library) left intact", shadow[2] == 7);
    Check("granule 0 untouched", shadow[0] == linker::kCfiInvalidShadow);
    Check("only the one invalid granule changed", changed == 1);

    // Out-of-shadow range is a no-op.
    int oob = linker::CfiMarkUncheckedRange(start, end, base, 64u << linker::kCfiShadowGranularity);
    Check("range past shadow end -> no change", oob == 0);
}

// Real fault injection: enable MDWE (PR_MDWE_REFUSE_EXEC_GAIN) in a child
// process, then confirm the loader REPORTS failure (returns nullptr with
// kError) instead of silently continuing with a non-executable "loaded"
// module. This is the real-world shape of the bug this harness guards
// against: SetSegmentProtections() used to ignore mprotect's return value, so
// a device/kernel that denies PROT_EXEC on a previously-writable page (which
// is exactly what MDWE does, and what some SELinux/seccomp policies also do)
// would leave the module mapped non-executable and SIGSEGV on first use
// instead of falling back to android_dlopen_ext.
void TestMprotectDenialFallsBack(const char* path, bool anonymous) {
    printf("== mprotect(PROT_EXEC) denial (MDWE), %s: %s\n",
           anonymous ? "anonymous" : "file-backed", path);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        printf("  cannot open %s\n", path);
        g_failures++;
        return;
    }

    pid_t pid = fork();
    if (pid == 0) {
        if (prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN, 0, 0, 0) != 0) {
            // Kernel too old for MDWE; nothing to inject. Report "skipped" via
            // a distinct exit code so the parent doesn't count it as a fail.
            _exit(2);
        }
        linker::LoadError err = linker::LoadError::kNone;
        void* h = linker::Dlopen(fd, "mdwe-test", anonymous, &err);
        bool correct = (h == nullptr) && (err == linker::LoadError::kError);
        _exit(correct ? 0 : 1);
    }
    close(fd);
    int st = 0;
    waitpid(pid, &st, 0);
    if (WIFEXITED(st) && WEXITSTATUS(st) == 2) {
        printf("  (kernel does not support MDWE, skipping)\n");
        return;
    }
    bool correct = WIFEXITED(st) && WEXITSTATUS(st) == 0;
    Check("PROT_EXEC denial is reported as a load failure, not silently ignored", correct);
}

// Unit test for the GNU-property BTI parser with a synthetic note (arch-neutral).
void TestBtiParse() {
    printf("== gnu property BTI parse\n");
    auto make = [](uint32_t feat, uint8_t* out) -> size_t {
        auto w = [&](size_t off, uint32_t v) { memcpy(out + off, &v, 4); };
        w(0, 4);                                   // namesz
        w(4, 16);                                  // descsz
        w(8, NT_GNU_PROPERTY_TYPE_0);              // type
        memcpy(out + 12, "GNU", 4);                // name
        w(16, GNU_PROPERTY_AARCH64_FEATURE_1_AND); // pr_type
        w(20, 4);                                  // pr_datasz
        w(24, feat);                               // feature bits
        w(28, 0);                                  // padding to 8
        return 32;
    };
    uint8_t buf[64] = {0};
    size_t n = make(GNU_PROPERTY_AARCH64_FEATURE_1_BTI, buf);
    Check("note with BTI bit -> detected", linker::GnuPropertyNoteHasBti(buf, n));
    n = make(0, buf);  // PAC only / no BTI
    Check("note without BTI bit -> not detected", !linker::GnuPropertyNoteHasBti(buf, n));
    Check("empty note -> not detected", !linker::GnuPropertyNoteHasBti(buf, 0));
}

}  // namespace

int main(int argc, char** argv) {
    setvbuf(stdout, nullptr, _IONBF, 0);  // unbuffered: survive a crash mid-test
#ifdef SEGV_DIAG
    InstallSegvHandler();
#endif
    if (argc < 2) {
        printf("usage: %s <test_lib.so> [more.so ...]\n", argv[0]);
        return 2;
    }
    // `--module f.so ...` drives module-shaped libs; otherwise the args are
    // test_lib variants exercised symbol-by-symbol.
    if (strcmp(argv[1], "--module") == 0) {
        for (int i = 2; i < argc; i++) {
            ExerciseModule(argv[i], /*anonymous=*/true);
            ExerciseModule(argv[i], /*anonymous=*/false);
        }
        printf("\n%s (%d failure(s))\n", g_failures == 0 ? "ALL PASS" : "FAILURES", g_failures);
        return g_failures == 0 ? 0 : 1;
    }

    TestCfiShadow();
    TestBtiParse();
    for (int i = 1; i < argc; i++) {
        ExerciseSystem(argv[i]);
        ExerciseCustom(argv[i], /*anonymous=*/true);
        ExerciseCustom(argv[i], /*anonymous=*/false);
        TestMprotectDenialFallsBack(argv[i], /*anonymous=*/true);
        TestMprotectDenialFallsBack(argv[i], /*anonymous=*/false);
    }
    printf("\n%s (%d failure(s))\n", g_failures == 0 ? "ALL PASS" : "FAILURES", g_failures);
    return g_failures == 0 ? 0 : 1;
}
