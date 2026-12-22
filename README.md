# NyaZygisk

NyaZygisk is an open-source Zygote injection framework implemented via [`ptrace`](https://man7.org/linux/man-pages/man2/ptrace.2.html) for APatch, KernelSU, and Magisk.
It loads both **Magisk Zygisk API** modules and **Zygisk Next (ZN) API** modules from a single implementation, and can replace Magisk's built-in Zygisk.

NyaZygisk is a fork of [JingMatrix/NeoZygisk](https://github.com/JingMatrix/NeoZygisk), extended with Zygisk Next API compatibility, additional trace hiding, and broader platform support.

## Why NyaZygisk

There are two distinct module APIs in the Zygisk ecosystem:

* **Magisk Zygisk API** (`zygisk_module_entry`): used by most Zygisk modules, such as LSPosed.
* **Zygisk Next API** (`zn_module`, declared in `zn_modules.txt`): introduced by Zygisk Next after it went closed-source, offering inline / PLT hooking and HyperOS Rust Runtime callbacks.

Before NyaZygisk, running both kinds of modules with open-source software meant stacking two modules: a Zygisk implementation (NeoZygisk or ReZygisk) plus a separate ZN loader (ZNNext). NyaZygisk does both in one GPL-3.0 module.

| | Zygisk Next | **NyaZygisk** | NeoZygisk | ReZygisk | ZNNext |
| :--- | :--- | :--- | :--- | :--- | :--- |
| License | Closed source | **GPL-3.0** | GPL-3.0 | AGPL-3.0 | GPL-3.0 |
| Magisk Zygisk API | ✅ | ✅ v5 | ✅ v5 | ✅ v5 | ❌ |
| Zygisk Next API | ✅ | ✅ v4 | ❌ | ❌ | ✅ v4 |
| HyperOS Runtime API | ✅ | ✅ v1 | ❌ | ❌ | ✅ |
| Both APIs in one module | ✅ | ✅ | ❌ | ❌ | ❌ |

A detailed comparison (in Traditional Chinese) is available at [nkbe.top](https://nkbe.top/posts/zygisk-implementations-compare/).

## Features

### Dual API support

* **Magisk Zygisk API v5:** full compatibility with modules built for [Magisk's built-in Zygisk](https://github.com/topjohnwu/Magisk/tree/master/native/src/core/zygisk).
* **Zygisk Next API v4:** loads modules declared in `zn_modules.txt`, providing:
  * multi-module chained `inlineHook` via [Dobby](https://github.com/LSPosed/Dobby) (or [rv64hook](https://github.com/eirv/riscv64-inline-hook) on `riscv64`) and `pltHook` via [YukiPLT](https://github.com/Rouyashiki/YukiPLT) (default), [ByteHook](https://github.com/bytedance/bhook), or [LSPlt](https://github.com/HSSkyBoy/LSPlt) (hardened fork of `LSPosed/LSPlt`);
  * ELF symbol resolution, including `.gnu_debugdata` LZMA decompression for stripped system libraries;
  * companion processes hosted by the root daemon (`zygiskd`), including brokered companion connects for specialized `hyos_spawner` children and on-demand `init`-spawned native services (`artd`, lazy HALs, system daemons) matched via `name=` / `path=` in `zn_modules.txt`.
* **HyperOS Runtime API v1:** application callbacks for modules targeting Xiaomi's `hyos_spawner`.

### DenyList and trace hiding

* CleanNs-only mount isolation for apps on the DenyList, backed by a persistent auto-respawning `nsdaemon` (zero `umount()`/`umount2()` inside Zygote) with `/product` overlay safety (see [The DenyList Explained](#the-denylist-explained)).
* Complete removal of injection traces once all Zygisk modules are unloaded, including traces left by the unloading itself, symmetric ARM64 `[anon:cfi shadow]` cleanup, zero `emutls`/TLS destructor residue, `ptrace_message` scrubbing, and quiet Release builds (`ZYGISK_INJECTOR_NO_LOG`, neutral `DT_SONAME`).
* Default resident `init` lifecycle bridge (`init_agent=1`) via ELF PLT/GOT relocation hooking (including Android APS2 packed relocations) across `arm64-v8a`, `armeabi-v7a`, `x86_64`, and `riscv64` over an abstract `u:r:init:s0` UNIX datagram socket with `SO_PASSSEC` peer authentication, `.injecting` bootloop sentinel, and `TRACE_ROLLBACK_FAILED` recovery, paired with `pidfd_open` Zygote exit tracking (no PID 1 `wait*` hooks, no `libc.so` `.text` edits; automatic `ptrace` fallback if `init` is statically linked or a live Zygote launch is missed).
* Runtime work directory at `/data/system_de/0/.nz` (root-only `0700`, `system_file` label, no custom SELinux types). It lives under `/data/system_de` (`0550 system:system`) and `/data/system_de/0` (`0770 system:system`), so apps cannot traverse or stat it even if they know the path. Configuration is read by the root daemon/tracer and passed into the injected library, and IPC uses per-boot salted prefix-free 32-hex abstract UNIX sockets (with Linux `AF_UNIX` autobind for control replies), so neither the directory path nor recognizable socket prefixes appear in app memory or socket listings.
* Optional memory map anonymization, custom ELF module loader, and CFI shadow handling.
* FD-tracked `TracerPid` sanitization.
* System property spoofing via `spoof.prop` (see [Property Spoofing](#property-spoofing)).

### Platform support

* APatch / FolkPatch, KernelSU / SukiSU, and Magisk.
* KernelSU LKM late-load mode and KernelSU emulated soft reboot (temporary root).
* HyperOS `hyos_spawner` runtime injection.
* Android 17 QPR2 Zygote signatures (including GrapheneOS and OEM variants) and automatic KernelSU `kernel_umount` fallback when `/system/bin/zygote_next` is present.
* Full 16 KB page-size alignment (`--hash-style=both`) and ARM64 BTI/PAC support.
* `riscv64` devices, with ZN inline hooks backed by [rv64hook](https://github.com/eirv/riscv64-inline-hook).

### WebUI

NyaZygisk ships an offline 3-tab WebUI (compatible with KernelSU, SukiSU, APatch, FolkPatch, WebUIX, and MMRL WebUI hosts) with light/dark theme adaptation and English, Traditional Chinese, and Simplified Chinese localization:

* **Overview:** real-time status of the monitor (including healthy `Bridge` and `Tracing` states), Zygote, and daemon; device & environment details (Root implementation, vendor ROM, Kernel, Android SDK, ABI); active modules labelled `Zygisk` / `ZN` with `Companion` and target process bindings.
* **App exclusion:** per-app module exclusion list for user apps with search, All/Excluded filtering, shared-UID grouping, and optional DenyList-style mount hiding (`exclude_unmount`).
* **Settings:** runtime hiding switches, ZN PLT hook engine selector, language switcher, one-tap diagnostic summary copy for issue reports, and direct links to the [Telegram channel](https://t.me/nyazygisk) and [GitHub repository](https://github.com/HSSkyBoy/NyaZygisk).

### Runtime options

All options are stored in `/data/system_de/0/.nz/config.prop` and can be toggled in the WebUI. Changes apply to newly started app processes or on the next reboot:

* **Init lifecycle bridge** (`init_agent=1`, on by default): installs resident ELF PLT/GOT relocation hooks (`libsys_bridge.so`, supporting standard and Android APS2 packed relocations across `arm64-v8a`, `armeabi-v7a`, `x86_64`, and `riscv64`) into PID 1 (`init`) without modifying `libc.so` `.text` pages, streaming pre-`exec*` events over an abstract `u:r:init:s0` UNIX datagram socket with `SO_PASSSEC` peer authentication while tracking Zygote exits via `pidfd_open` (no PID 1 `wait*` hooks) so PID 1 stays untraced (`TracerPid: 0`) during normal operation. Automatically falls back to `ptrace` if `init` is statically linked, if the bridge misses a live Zygote spawn, or when `init_agent=0` is set (or disabled in the WebUI).
* **PLT hook engine** (`plt_engine=yukiplt|bytehook|lsplt`, default `yukiplt`): selects the PLT/GOT hook backend used for ZN modules.
* **Anonymous memory** (`anonymous_memory=1`, experimental, off by default): after specialization, converts module mappings in `/proc/self/maps` into anonymous mappings. Some devices report stability issues such as SystemUI failing to start or `Monitor: NO`; disable it first if you encounter issues.
* **Custom linker** (`custom_linker=1`, experimental, off by default): loads modules with NyaZygisk's built-in ELF loader instead of the system linker so they never enter `solist`. Modules using unsupported features (such as `PT_TLS`) fall back automatically to the system linker.
* **App exclusion** (`exclude_apps`, `exclude_unmount`): managed from the WebUI to skip module loading and enter CleanNs mount isolation for selected user apps (including shared-UID grouping and isolated-process UID tracking). Changes take effect on the app's next launch.

## Requirements

| Item | Requirement |
| :--- | :--- |
| Android | 7.1 (API 25) or newer |
| Architecture | `arm64-v8a`, `armeabi-v7a`, `x86_64`, `riscv64` |
| APatch | 10762 or newer |
| KernelSU | kernel 10940 or newer, ksud 11425 or newer |
| Magisk | 26402 or newer, with built-in Zygisk **disabled** |

Install only one Zygisk implementation at a time. NyaZygisk replaces NeoZygisk, ReZygisk, and Zygisk Next; do not install it alongside them.

## Installation

1. Download the latest release from [GitHub Releases](https://github.com/HSSkyBoy/NyaZygisk/releases).
2. Install the zip from your root manager (APatch, KernelSU, or Magisk).
3. Reboot.
4. Check the module description or open the WebUI to confirm the daemons are running.

Use the `release` build for daily use. The `debug` build has verbose logging and should only be used to collect logs for bug reports.

## Official Channel

* Telegram: [@NyaZygisk](https://t.me/nyazygisk)

## The DenyList Explained

Modern systemless root solutions operate by creating overlay filesystems using [`mount`](https://man7.org/linux/man-pages/man8/mount.8.html) rather than directly modifying system partitions. The DenyList hides these modifications by controlling the [mount namespace](https://man7.org/linux/man-pages/man7/mount_namespaces.7.html) of each application process.

| Application State | Mount Namespace Visibility | Use Case |
| :--- | :--- | :--- |
| **Granted Root Privileges** | Root solution mounts + module mounts | Trusted apps that require root access (e.g., advanced file managers). |
| **On DenyList** | Clean, unmodified mount namespace | Apps that perform root detection. Root and module mounts are hidden. |

Since `v2.7.0`, NyaZygisk uses **CleanNs-only mount isolation**:

* NyaZygisk never calls `umount()` or `umount2()` inside the Zygote process itself, preventing `/product` resource overlay or font crashes and avoiding mutations to Zygote's mount table.
* A persistent, auto-respawning `nsdaemon` maintains a clean reference mount namespace. When an app on the DenyList or excluded via the WebUI (`exclude_unmount=1`) specializes, the child process switches into that clean namespace via `setns()` (skipping only if an `app_zygote` holds conflicting open file descriptors).
* On Android 17+ devices where `/system/bin/zygote_next` is present, KernelSU's `kernel_umount` is preserved as a fallback for native isolated services that bypass `app_process`.

### Configuration

> [!TIP]
> **KernelSU / SukiSU users:** disable **"Unmount modules by default"** (預設解除掛載 / 默认卸载模块) in KernelSU / SukiSU Manager, and instead manage per-app exclusion and unmounting in **NyaZygisk WebUI (`App exclusion` + `Unmount for excluded apps`)**.
>
> Leaving global default unmount enabled marks every non-root app as `uid_should_umount` (`PROCESS_ON_DENYLIST`), forcing blanket CleanNs unmounting across all regular apps. This reduces per-app control and can interfere with module overlays or DenyList-aware modules. Disabling it and choosing target apps in the NyaZygisk WebUI keeps ordinary apps working normally while hiding both Zygisk modules and module mounts in one place.

* **KernelSU / SukiSU:** disable **"Unmount modules by default"** in the manager and use NyaZygisk WebUI (`App exclusion` + `Unmount for excluded apps`).
* **APatch / FolkPatch:** use NyaZygisk WebUI (`App exclusion` + `Unmount for excluded apps`), or toggle **`Umount modules`** for the target app.
* **Magisk:** use the **`Configure DenyList`** menu (or NyaZygisk WebUI).

> [!IMPORTANT]
> Magisk's **`Enforce DenyList`** option enables Magisk's *own* DenyList, which is separate from NyaZygisk, does not guarantee hiding all mount traces, and may conflict with NyaZygisk. Keep it disabled.

## Property Spoofing

During the `service` boot stage, `spoof-props.sh` waits asynchronously for `sys.boot_completed=1` before applying `/data/system_de/0/.nz/spoof.prop` via `resetprop -n`, so early-boot ADB debugging and vendor HALs (such as OPlus/OnePlus fingerprint HAL and TEE services) initialize cleanly against the genuine boot state. User edits to `/data/system_de/0/.nz/spoof.prop` are preserved across module updates. The default file covers:

* bootloader and verified boot state (`ro.boot.verifiedbootstate`, `ro.boot.vbmeta.device_state`, `ro.boot.flash.locked`, ...);
* build type and debuggable flags;
* vendor-specific properties for MIUI, Realme, OPlus, and Samsung (OEM-specific keys are only rewritten when already present on the ROM so foreign vendor properties are never fabricated).

If not explicitly specified in `spoof.prop`, `ro.boot.vbmeta.digest` is preserved when already a valid non-zero 64-hex digest, and generated randomly otherwise. Edit `/data/system_de/0/.nz/spoof.prop` to add, change, or remove entries (or remove the file to disable property spoofing); lines starting with `#` are ignored.

## Building

Requirements: JDK 21, Android SDK with NDK `27.2.12479018`, Rust with [`cargo-ndk`](https://github.com/bbqsrc/cargo-ndk).

```sh
./gradlew zipRelease zipDebug
```

The module zips are written to `module/build/outputs/release/`.

## Credits & Acknowledgements

* [NeoZygisk](https://github.com/JingMatrix/NeoZygisk): the original base project
* [XiaoTong6666](https://github.com/XiaoTong6666) ([XiaoTong6666/NeoZygisk](https://github.com/XiaoTong6666/NeoZygisk)): resident `init` lifecycle bridge protocol, bounded `ZygoteRecovery` state machine, and `ElfImage` bounds-validation design
* [Magisk](https://github.com/topjohnwu/Magisk): the foundation of modern Android root and Zygisk
* [ZygiskNext](https://github.com/Dr-TSNG/ZygiskNext): the original Zygisk Next architecture and API
* [ZNNext](https://github.com/VeryBaaad/ZNNext): reference implementation of the standalone Zygisk Next API
* [Dobby](https://github.com/LSPosed/Dobby): inline hooking engine
* [rv64hook](https://github.com/eirv/riscv64-inline-hook): inline hooking engine for RISC-V 64
* [YukiPLT](https://github.com/Rouyashiki/YukiPLT): default in-place PLT/GOT hooking library for ZN modules
* [ByteHook](https://github.com/bytedance/bhook): optional PLT hooking library for ZN modules
* [HSSkyBoy/LSPlt](https://github.com/HSSkyBoy/LSPlt): hardened fork of [LSPosed/LSPlt](https://github.com/LSPosed/LSPlt), optional PLT hooking library for Android
* [xz-embedded](https://github.com/tukaani-project/xz-embedded): `.gnu_debugdata` decompression

## License

NyaZygisk is licensed under the [GNU General Public License v3.0](LICENSE).
