#pragma once

#include <cstddef>
#include <cstdint>

namespace zn::hook {

enum class PltEngine { kYukiPlt, kByteHook, kLsplt };

void setPltEngine(PltEngine e);
void initPltEngineFromConfig();
PltEngine getPltEngine();

// Number of paired RX/RW tail-jump stub slabs allocated in this process.
// Single-module PLT hooks use direct GOT patching and allocate zero slabs.
size_t getStubSlabCount();

// Invokes `fn(code_base, code_size, arg)` for every live RX stub slab without
// holding the internal StubPool lock across the callback.
void forEachStubSlab(void (*fn)(uintptr_t code_base, size_t size, void* arg), void* arg);

// Coordinates YukiPLT's process-owner guard across fork() when YukiPLT was
// initialized in the parent (e.g. a ZN module hooked a symbol in Zygote).
// Returns true if the caller must invoke afterForkParent/afterForkChild.
bool prepareFork();
void afterForkParent();
void afterForkChild();

// True if ByteHook was initialized or any inline/PLT hook chain is active
// (so libzygisk.so and its dispatch stubs must stay mapped).
bool hasActiveHooks();

// Reclaims idle YukiPLT storage if YukiPLT was initialized in this process and
// has no active hooks remaining (no-op if YukiPLT was never initialized).
void trimIdleStorage();

// Invokes `fn(arg)` while holding pltMutex() -> inlineMutex() -> StubPool::mutex()
// in canonical lock order, serializing resident .data/.bss mremap against concurrent
// hook mutations.
void withHookLocksHeld(void (*fn)(void* arg), void* arg);

// Multi-module chain-capable PLT hook. Calling with hook == previously returned
// *original unhooks that module's entry without disrupting other modules in the chain.
bool pltHook(void* base, const char* symbol, void* hook, void** original);

// Multi-module chain-capable inline hook. Multiple modules may hook the same target
// address; each receives an *original trampoline that chains to the previous hook
// (and ultimately to the relocated original function).
bool inlineHook(void* target, void* addr, void** original, void* caller_addr = nullptr);

// Unhooks a single module's inline hook on `target` (matching `caller_addr`'s DSO
// when multiple hooks are stacked, or popping the latest hook otherwise). Calls the
// underlying unhook engine only once the last hook on `target` is removed.
bool inlineUnhook(void* target, void* caller_addr = nullptr);

}  // namespace zn::hook
