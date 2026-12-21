#include "interpose.hpp"

#include <dlfcn.h>
#include <link.h>

#include <atomic>
#include <cstring>
#include <new>
#include <utility>

#include "linker.hpp"
#include "logging.hpp"

namespace linker {

namespace {

// ---- dl_iterate_phdr -------------------------------------------------------
// Defer to the real implementation first so the main executable (somain) and
// system libraries appear in standard load order before dynamically loaded
// modules, matching bionic's solist order. ZN modules commonly locate the host
// executable's base address (e.g. artd) by taking the first entry whose
// dlpi_addr != getauxval(AT_BASE); reporting custom-loaded modules first would
// hand them their own base instead. Exception unwinding and self-lookups still
// reach our images once the system list returns 0.

struct IterateCtx {
    int (*cb)(dl_phdr_info *, size_t, void *);
    void *data;
    int result;
    bool stop;
};

void EmitImage(Image *img, void *arg) {
    auto *ctx = static_cast<IterateCtx *>(arg);
    if (ctx->stop) return;

    dl_phdr_info info{};
    info.dlpi_addr = img->base();
    info.dlpi_name = img->name().c_str();
    info.dlpi_phdr = img->phdr();
    info.dlpi_phnum = static_cast<ElfW(Half)>(img->phnum());
    // Remaining fields (TLS, adds/subs) are left zero: we refuse TLS modules,
    // and the unwinder does not consult the counters.

    int r = ctx->cb(&info, sizeof(info), ctx->data);
    if (r != 0) {
        ctx->result = r;
        ctx->stop = true;
    }
}

int MyIteratePhdr(int (*cb)(dl_phdr_info *, size_t, void *), void *data) {
    if (cb == nullptr) return 0;
    int r = dl_iterate_phdr(cb, data);
    if (r != 0) return r;
    IterateCtx ctx{cb, data, 0, false};
    ForEachImage(EmitImage, &ctx);
    return ctx.result;
}

// ---- dladdr ----------------------------------------------------------------

int MyDladdr(const void *addr, Dl_info *info) {
    if (info == nullptr) return 0;
    std::shared_ptr<Image> img = FindImageByAddress(addr);
    if (img == nullptr) return dladdr(addr, info);

    // Synthesize a Dl_info: fname/fbase name the image, and a reverse symbol
    // lookup fills sname/saddr when a defined symbol precedes the address —
    // what a module's own dladdr(self) call expects for logging/backtraces.
    memset(info, 0, sizeof(*info));
    info->dli_fname = img->name().c_str();
    info->dli_fbase = reinterpret_cast<void *>(img->base());
    void *saddr = nullptr;
    if (const char *sname = img->AddrToSym(addr, &saddr)) {
        info->dli_sname = sname;
        info->dli_saddr = saddr;
    }
    return 1;
}

// ---- dlsym / dlclose -------------------------------------------------------

void *MyDlsym(void *handle, const char *symbol) {
    bool found = false;
    void *sym = TryDlsym(handle, symbol, &found);
    if (found) return sym;
    return dlsym(handle, symbol);
}

int MyDlclose(void *handle) {
    bool found = false;
    bool closed = TryDlclose(handle, &found);
    if (found) return closed ? 0 : -1;
    return dlclose(handle);
}

// ---- __cxa_atexit / __cxa_finalize / __cxa_thread_atexit_impl --------------

using CxaAtexitFn = int (*)(void (*)(void *), void *, void *);
using CxaFinalizeFn = void (*)(void *);
using CxaThreadAtexitImplFn = int (*)(void (*)(void *), void *, void *);

CxaAtexitFn RealCxaAtexit() {
    static std::atomic<CxaAtexitFn> cached{nullptr};
    CxaAtexitFn fn = cached.load(std::memory_order_acquire);
    if (fn != nullptr) return fn;
    fn = reinterpret_cast<CxaAtexitFn>(dlsym(RTLD_DEFAULT, "__cxa_atexit"));
    if (fn != nullptr) cached.store(fn, std::memory_order_release);
    return fn;
}

CxaFinalizeFn RealCxaFinalize() {
    static std::atomic<CxaFinalizeFn> cached{nullptr};
    CxaFinalizeFn fn = cached.load(std::memory_order_acquire);
    if (fn != nullptr) return fn;
    fn = reinterpret_cast<CxaFinalizeFn>(dlsym(RTLD_DEFAULT, "__cxa_finalize"));
    if (fn != nullptr) cached.store(fn, std::memory_order_release);
    return fn;
}

CxaThreadAtexitImplFn RealCxaThreadAtexitImpl() {
    static std::atomic<CxaThreadAtexitImplFn> cached{nullptr};
    CxaThreadAtexitImplFn fn = cached.load(std::memory_order_acquire);
    if (fn != nullptr) return fn;
    fn = reinterpret_cast<CxaThreadAtexitImplFn>(dlsym(RTLD_DEFAULT, "__cxa_thread_atexit_impl"));
    if (fn != nullptr) cached.store(fn, std::memory_order_release);
    return fn;
}

std::shared_ptr<Image> FindOwningImage(void *dso_handle, void *ret_addr) {
    if (dso_handle != nullptr) {
        if (auto img = FindImageByAddress(dso_handle)) return img;
    }
    if (ret_addr != nullptr) {
        if (auto img = FindImageByAddress(ret_addr)) return img;
    }
    return nullptr;
}

int MyCxaAtexit(void (*fn)(void *), void *arg, void *dso_handle) {
    if (auto img = FindOwningImage(dso_handle, __builtin_return_address(0))) {
        img->RegisterAtExit(fn, arg, dso_handle);
        return 0;
    }
    if (auto real = RealCxaAtexit()) {
        return real(fn, arg, dso_handle);
    }
    return -1;
}

void MyCxaFinalize(void *dso_handle) {
    if (dso_handle != nullptr) {
        if (auto img = FindImageByAddress(dso_handle)) {
            img->RunAtExitHandlers(dso_handle);
            return;
        }
    }
    if (auto real = RealCxaFinalize()) {
        real(dso_handle);
    }
}

struct ThreadDtorThunk {
    std::shared_ptr<Image> image;
    void (*dtor)(void *);
    void *obj;
};

void RunThreadDtorThunk(void *raw) {
    auto *thunk = static_cast<ThreadDtorThunk *>(raw);
    if (thunk == nullptr) return;
    std::shared_ptr<Image> pinned = std::move(thunk->image);
    void (*dtor)(void *) = thunk->dtor;
    void *obj = thunk->obj;
    delete thunk;
    if (dtor != nullptr) {
        dtor(obj);
    }
    if (pinned != nullptr) {
        pinned->DecrementActiveTlsDtors();
    }
}

int MyCxaThreadAtexitImpl(void (*dtor)(void *), void *obj, void *dso_handle) {
    auto real = RealCxaThreadAtexitImpl();
    if (real == nullptr) return -1;

    if (auto img = FindOwningImage(dso_handle, __builtin_return_address(0))) {
        auto *thunk = new (std::nothrow) ThreadDtorThunk{img, dtor, obj};
        if (thunk == nullptr) return -1;
        img->IncrementActiveTlsDtors();
        // Pass nullptr as dso_handle so Bionic does not associate this entry with a custom image.
        int rc = real(&RunThreadDtorThunk, thunk, nullptr);
        if (rc != 0) {
            img->DecrementActiveTlsDtors();
            delete thunk;
        }
        return rc;
    }
    return real(dtor, obj, dso_handle);
}

#if defined(__arm__)
// ---- dl_unwind_find_exidx (arm32 only) -------------------------------------
// The arm EABI unwinder calls this to find a module's .ARM.exidx table.
extern "C" _Unwind_Ptr __real_dl_unwind_find_exidx(_Unwind_Ptr pc, int *pcount);

_Unwind_Ptr MyUnwindFindExidx(_Unwind_Ptr pc, int *pcount) {
    std::shared_ptr<Image> img = FindImageByAddress(reinterpret_cast<const void *>(pc));
    if (img != nullptr) {
        const ElfW(Phdr) *ph = img->phdr();
        for (size_t i = 0; i < img->phnum(); i++) {
            if (ph[i].p_type == PT_ARM_EXIDX) {
                *pcount = ph[i].p_memsz / 8;
                return static_cast<_Unwind_Ptr>(img->base() + ph[i].p_vaddr);
            }
        }
        *pcount = 0;
        return 0;
    }
    return dl_unwind_find_exidx(pc, pcount);
}
#endif

struct Entry {
    const char *name;
    void *fn;
};

const Entry kTable[] = {
    {"dl_iterate_phdr", reinterpret_cast<void *>(&MyIteratePhdr)},
    {"dladdr", reinterpret_cast<void *>(&MyDladdr)},
    {"dlsym", reinterpret_cast<void *>(&MyDlsym)},
    {"dlclose", reinterpret_cast<void *>(&MyDlclose)},
    {"__cxa_atexit", reinterpret_cast<void *>(&MyCxaAtexit)},
    {"__cxa_finalize", reinterpret_cast<void *>(&MyCxaFinalize)},
    {"__cxa_thread_atexit_impl", reinterpret_cast<void *>(&MyCxaThreadAtexitImpl)},
#if defined(__arm__)
    {"dl_unwind_find_exidx", reinterpret_cast<void *>(&MyUnwindFindExidx)},
#endif
};

}  // namespace

void *InterposeLookup(const char *name) {
    for (const auto &e : kTable) {
        if (strcmp(e.name, name) == 0) return e.fn;
    }
    return nullptr;
}

}  // namespace linker
