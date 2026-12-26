<div align="center">

# NyaZygisk

**Open-source Zygisk implementation for APatch, KernelSU, and Magisk**

[![Release](https://img.shields.io/github/v/release/HSSkyBoy/NyaZygisk?label=Release&logo=github)](https://github.com/HSSkyBoy/NyaZygisk/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/HSSkyBoy/NyaZygisk/total?label=Downloads)](https://github.com/HSSkyBoy/NyaZygisk/releases)
[![License](https://img.shields.io/github/license/HSSkyBoy/NyaZygisk?logo=gnu)](LICENSE)
[![Telegram](https://img.shields.io/badge/Telegram-%40NyaZygisk-blue?logo=telegram)](https://t.me/nyazygisk)

[Features](#features) · [How it works](#how-it-works) · [Compatibility](#compatibility) · [Installation](#installation) · [Usage](#usage) · [Configuration](#configuration-reference) · [FAQ](#faq) · [Building](#building)

English | [简体中文](README_zh-CN.md)

</div>

---

NyaZygisk is an open-source Zygisk implementation for APatch, KernelSU, and Magisk, forked from [JingMatrix/NeoZygisk](https://github.com/JingMatrix/NeoZygisk) and maintained independently. A single GPL-3.0 module provides the classic Zygisk, Zygisk Next, and HyperOS Runtime interfaces, so existing modules run without stacking several loaders.

The project's other focus is leaving fewer traces behind. By default it does not keep `init` under trace, it hides mounts without unmounting inside Zygote, and it cleans up after modules unload. Most of this happens automatically, with nothing to configure after installation.

## Features

### Several APIs in one module

Modules from different ecosystems can run side by side, with one daemon managing loading and root companion processes (verifying peer UID `root` / `system` for Magisk Zygisk companions, and per-session 128-bit tokens for ZN companions).

| Interface | Version | Modules or scenario |
| :--- | :---: | :--- |
| Magisk Zygisk API | v5 | Modules written for Magisk's built-in Zygisk, such as LSPosed |
| Zygisk Next API | v4 | Modules that declare targets in `zn_modules.txt` |
| HyperOS Runtime API | v1 | Apps started by Xiaomi's `hyos_spawner` |

On APatch and KernelSU, modules that rely on Magisk Zygisk work as they are, with no changes from their authors.

### Zygisk Next module support

Modules using `zn_modules.txt` get full hooking and symbol resolution.

- **Chained inline hooks**: several modules can hook one function without overwriting each other. `arm64`, `arm`, and `x86_64` use [Dobby](https://github.com/LSPosed/Dobby); `riscv64` uses [rv64hook](https://github.com/eirv/riscv64-inline-hook).
- **Selectable PLT/GOT engine**: on `arm64`, `arm`, and `x86_64`, [YukiPLT](https://github.com/Rouyashiki/YukiPLT) is the default, rewriting entries atomically and restoring RELRO at once (with automatic fallback to LSPlt if a target fails). If a module has compatibility problems, switch to [ByteHook](https://github.com/bytedance/bhook) or hardened [LSPlt](https://github.com/HSSkyBoy/LSPlt) in the WebUI. On `riscv64`, PLT/GOT hooks always use LSPlt.
- **ELF symbol resolution**: symbols resolve across libraries, and `.gnu_debugdata` is decompressed for stripped system libraries.
- **Managed ZN companions**: `zygiskd` hosts root companion processes and authorizes each ZN companion request with a per-session 128-bit token and canonical library path check.

### Beyond Zygote

Some features need to reach processes that are not forked from Zygote.

- **Native service injection**: injects `init`-spawned services such as `artd`, lazy HALs, and system daemons on demand, matched by `name=` or `path=` in `zn_modules.txt`, including APEX symlinked paths.
- **HyperOS support**: application callbacks and brokered companion connections for `hyos_spawner`.

### Low-trace monitoring

A monitor that stays attached to `init` with `ptrace` leaves a non-zero `TracerPid` in `/proc/1/status`. By default NyaZygisk uses a small resident bridge, `libsys_bridge.so`, which patches PLT/GOT entries in `init` to learn about process launches, then tracks Zygote exits with `pidfd_open` and `epoll` (Linux 5.3+, falling back to timer-based liveness polling on older kernels).

- PID 1 stays at `TracerPid: 0` in normal operation.
- No `libc.so` code pages are modified, and PID 1's `wait*` calls are not hooked.
- Standard and Android APS2 packed relocations are supported.
- A 3-second bootstrap deadline and a bootloop sentinel guard against boot hangs. A statically linked `init`, a bootstrap failure or stale sentinel from a previous boot, or a missed live Zygote spawn falls back to `ptrace` (while a failed injection on a bridge-reported Zygote stays in bridge mode after bounded retries so PID 1 stays untraced).

### Unload cleanup and hardening

Leftover records are often easier to detect than the module itself, so cleanup is on by default.

- **In-process residue**: cleans linker records (`solist`), stack residue, ARM64 CFI shadow, `ptrace_message` (on kernels prior to Linux 5.3), and the trace of unloading itself, leaving no dangling TLS/`emutls` destructors.
- **Isolated runtime files**: the work directory `/data/system_de/0/.nz` is root-only (`0700`), keeps the stock `system_file` label, and adds no custom SELinux types.
- **No fixed IPC address**: the daemon uses abstract UNIX sockets with per-boot salted names and no constant prefix.
- **Quiet release builds**: injector logs are off and libraries use a neutral `SONAME`.

### Advanced hiding options

These change how modules are loaded and can affect stability, so they are off by default.

| Option | What it does | When to use it |
| :--- | :--- | :--- |
| Anonymous memory `anonymous_memory` | Turns module mappings in `/proc/self/maps` into anonymous memory after specialization | The target app is known to scan `maps` |
| Built-in linker `custom_linker` | Loads modules without the system linker, keeping them out of `solist` | The target app is known to walk loaded libraries |

The built-in linker falls back to the system linker for unsupported features such as `PT_TLS`.

### CleanNs mount hiding

Root solutions and modules usually overlay system files with mounts, which apps can detect. Instead of unmounting them one by one in the app process, NyaZygisk prepares a clean mount namespace in advance and moves target apps into it.

- A resident `nsdaemon` keeps the reference namespace and restarts if it exits.
- Target apps enter with `setns()` at specialization, skipping only when a child zygote (`app_zygote` or `webview_zygote`) holds conflicting open files.
- Zygote never calls `umount()` or `umount2()`, so its mount table is untouched and `/product` overlay or font crashes are avoided.
- On Android 17 and later with `/system/bin/zygote_next`, KernelSU's `kernel_umount` stays available for native isolated services that bypass `app_process`.

### Offline WebUI

Everyday tasks need no terminal. The bundled WebUI works offline, has light and dark themes, and supports 13 languages via modular `locales/*.json` files (follow system or choose from the language picker).

| Tab | Contents |
| :--- | :--- |
| Overview | Monitor, Zygote, and daemon status; device, ROM, kernel, SDK, and ABI info; active modules with type, companion, and target |
| Exclusion | App search, **All** / **Excluded** filter, shared-UID sync, **Restart app** badges, **Unmount for excluded apps** switch |
| Settings | Hiding options, monitoring mode, PLT hook engine, language picker, one-tap diagnostic summary |

### Boot-completed property spoofing

After boot, the module uses `resetprop` to rewrite properties related to the bootloader and system integrity. Waiting lets early ADB and vendor services such as fingerprint and TEE initialize against the real state first. See [Property spoofing](#property-spoofing) for the rules.

## How it works

```mermaid
flowchart TD
    init["init (PID 1)"] -->|"libsys_bridge.so bridge (ptrace as fallback)"| daemon["zygiskd (Rust daemon)"]
    daemon --> ns["nsdaemon: clean mount namespace"]
    daemon --> zygote["Zygote: Zygisk API v5 + ZN API v4"]
    daemon --> hyos["hyos_spawner: HyperOS Runtime API v1"]
    daemon --> svc["init native services: ZN API v4"]
    ns -.->|"setns() at app specialization"| zygote
```

1. **Boot**: the module has `init` load the bridge library and starts the Rust daemon `zygiskd`.
2. **Monitor**: the bridge reports each process before it starts, and `zygiskd` checks whether it is Zygote, `hyos_spawner`, or a service named in `zn_modules.txt`.
3. **Inject**: matching targets are injected.
4. **Load modules**: as apps fork from Zygote, their modules load and connect to any companions.
5. **Isolate**: DenyListed or excluded apps switch into the clean mount namespace.

See the [Architecture & Implementation Comparison](https://nkbe.top/posts/zygisk-implementations-compare/) for how this differs from other implementations.

## Compatibility

| Item | Supported |
| :--- | :--- |
| Android | 7.1 (API 25) to 18 Beta 2 (tested), including GrapheneOS and OEM Zygote signatures |
| Architectures | `arm64-v8a`, `armeabi-v7a`, `x86_64`, `riscv64`, with 16 KB pages and ARM64 BTI/PAC |
| Kernel | Linux 3.4 to 6.12 (legacy paths for `< 3.17` without `memfd_create` and `< 5.3` without `pidfd_open`) |
| APatch | 10762 or newer |
| KernelSU | Kernel 20000 or newer and `ksud` 20000 or newer (v2.0+), including LKM late-load and emulated soft reboot |
| Magisk | 26400 or newer, with built-in Zygisk disabled |
| OEM runtime | Xiaomi HyperOS `hyos_spawner` |

> **32-bit apps**: on 64-bit devices NyaZygisk injects only the 64-bit Zygote, so 32-bit apps load no Zygisk modules. The `armeabi-v7a` build is for 32-bit-only devices.

## Installation

### Before you start

- Remove other Zygisk implementations, including NeoZygisk, ReZygisk, and Zygisk Next.
- Keep only one root solution on the device.
- On Magisk, turn off built-in Zygisk.
- Check that your root manager meets the [compatibility](#compatibility) requirements.

### Steps

1. Download the latest `release` zip from [GitHub Releases](https://github.com/HSSkyBoy/NyaZygisk/releases/latest). Use `debug` builds only to collect logs for bug reports.
2. Flash it in APatch, KernelSU, or Magisk. Recovery installation is not supported.
3. Reboot.
4. Open the module WebUI or read the module description, and check that the monitor, Zygote, and daemon are running.

### Updating and uninstalling

Update the same way you install, then reboot. Hot install without a reboot applies only to a fresh install on KernelSU temporary root (late-load).

To uninstall, remove the module in your root manager. The uninstall script deletes the work directory, including your WebUI settings and `spoof.prop`, so back them up first if you need them.

## Usage

### Setup by root manager

| Root manager | Recommendation |
| :--- | :--- |
| KernelSU / SukiSU | Turn off "Umount modules by default" and pick apps with WebUI **Exclusion** |
| APatch / FolkPatch | Use WebUI **Exclusion**, or the manager's per-app "Umount modules" switch |
| Magisk | Use "Configure DenyList" or the WebUI; keep "Enforce DenyList" off |

The global default on KernelSU and SukiSU marks every non-root app as DenyListed, and that blanket unmounting can break module overlays or confuse DenyList-aware modules. Magisk's "Enforce DenyList" is Magisk's own mechanism, separate from NyaZygisk, and may conflict with mount hiding.

### DenyList vs app exclusion

The names are similar, but DenyList hides mounts while app exclusion stops modules from loading.

| Setup | Hides mounts | Loads modules |
| :--- | :---: | :---: |
| DenyList only | Yes | Yes |
| App exclusion (unmount on by default) | Yes | No |
| App exclusion with **Unmount for excluded apps** off | No | No |

Use DenyList when an app still needs a module but should not see the mounts. Use exclusion when no module should touch the app.

`exclude_unmount` applies globally to all apps in `exclude_apps` and overrides the root manager's DenyList / default unmount policy for Clean namespace selection. On Android 17+ (`/system/bin/zygote_next`), KernelSU's preserved `kernel_umount` still runs independently unless turned off in the KernelSU manager or app profile.

Exclusion also covers apps sharing a UID and isolated services. System apps, and apps sharing a UID with a system package, cannot be excluded.

### Opening the WebUI

KernelSU, SukiSU, APatch, and FolkPatch open it from the manager. The Magisk app has no module WebUI, so use WebUI X or MMRL. See the [WebUI Guide](https://nkbe.top/posts/nyazygisk-webui-guide/) for each tab.

## Configuration reference

WebUI settings are saved in `/data/system_de/0/.nz/config.prop`, which you can also edit by hand. The defaults suit most users.

| Key | Default | Takes effect | Description |
| :--- | :---: | :--- | :--- |
| `init_agent` | `1` | After reboot | Monitor through the `init` bridge; `0` forces `ptrace` |
| `plt_engine` | `yukiplt` | After reboot | PLT hook engine for ZN modules on `arm64`/`arm`/`x86_64`: `yukiplt`, `bytehook`, or `lsplt` (`riscv64` always uses `lsplt`) |
| `anonymous_memory` | `0` | After reboot | Experimental: anonymize module mappings |
| `custom_linker` | `0` | After reboot | Experimental: load modules with the built-in ELF linker |
| `exclude_apps` | empty | Next app launch | Comma-separated package names to exclude |
| `exclude_unmount` | `1` | Next app launch | Whether excluded apps also have module mounts hidden (overrides root manager DenyList / default unmount) |

### Property spoofing

Rules live in `/data/system_de/0/.nz/spoof.prop`, one `key=value` per line, and lines starting with `#` are ignored. The script waits up to 120 seconds for boot to complete and skips rewriting if it times out.

The default rules cover:

- Bootloader lock state and verified boot state.
- Build type, signing tags, and debug flags.
- Boot mode and VBMeta details.
- Some MIUI, Realme, OPlus, and Samsung properties.

Vendor-specific properties are rewritten only if the ROM already has them, so other brands' keys are never added. If the file sets no `ro.boot.vbmeta.digest` and the current value is invalid, the script generates a random one.

Module updates keep your edits. To disable spoofing, empty the file or comment out every line, then reboot. If you delete the file, the next module update writes the defaults back.

## FAQ

### Can I keep Zygisk Next or ReZygisk installed?

No. Keep only one Zygisk implementation at a time.

### Why does a 32-bit app load no modules?

On 64-bit devices only the 64-bit Zygote is injected. This is a current design limit, and 32-bit Android apps are quickly being phased out anyway.

### I added an app to DenyList. Why do modules still work in it?

DenyList only hides mounts. Use app exclusion to stop modules from loading.

### Should I enable anonymous memory or the built-in linker?

Usually not. Enable them only if the target app is known to scan for those traces, and turn them off first if something breaks.

### Will it pass every detector?

No. Results depend on the device, ROM, and detector, and **no Zygisk implementation can guarantee that**.

## Troubleshooting

| Symptom | Fix |
| :--- | :--- |
| WebUI shows **Not working** or **Status unknown** | Check for other Zygisk implementations, that Magisk's built-in Zygisk is off, and that you rebooted |
| "No supported WebUI bridge" | Open it with KernelSU, APatch, MMRL, or WebUI X |
| An excluded app still loads modules | Force-stop and reopen it, and watch for the **Restart app** badge |
| The exclusion toggle is greyed out | The app shares a UID with a system package and cannot be excluded |
| Crashes or SystemUI problems after changing settings | Turn off `anonymous_memory` and `custom_linker`, then reboot |
| `Monitor: NO` | Same as above; if it persists, test with `init_agent` set to `0` |
| Behaves like the old version after updating | Reboot the device |

### Reporting a bug

Open a [GitHub issue](https://github.com/HSSkyBoy/NyaZygisk/issues) with:

1. The WebUI **Diagnostics** summary, which lists version, environment, status, settings, and active modules.
2. Steps to reproduce.
3. Logs from a `debug` build, if you can reproduce it reliably.

## Building

```sh
git clone --recurse-submodules https://github.com/HSSkyBoy/NyaZygisk.git
cd NyaZygisk
./gradlew zipRelease
```

See the [CI workflow](.github/workflows/ci.yml) for the required JDK, Android SDK/NDK, and Rust toolchain.

## Community

- Telegram channel: [@NyaZygisk](https://t.me/nyazygisk)
- Bug reports: [GitHub Issues](https://github.com/HSSkyBoy/NyaZygisk/issues)

## Credits

- [NeoZygisk](https://github.com/JingMatrix/NeoZygisk): upstream base project
- [XiaoTong6666/NeoZygisk](https://github.com/XiaoTong6666/NeoZygisk): [XiaoTong6666](https://github.com/XiaoTong6666)'s `init` lifecycle bridge protocol, `ZygoteRecovery` state machine, and `ElfImage` bounds validation
- [Magisk](https://github.com/topjohnwu/Magisk): Android root and Zygisk foundation
- [ZygiskNext](https://github.com/Dr-TSNG/ZygiskNext): original Zygisk Next architecture and API
- [ZNNext](https://github.com/VeryBaaad/ZNNext): standalone Zygisk Next API reference
- [Dobby](https://github.com/LSPosed/Dobby) and [rv64hook](https://github.com/eirv/riscv64-inline-hook): inline hooking engines
- [YukiPLT](https://github.com/Rouyashiki/YukiPLT), [ByteHook](https://github.com/bytedance/bhook), and [HSSkyBoy/LSPlt](https://github.com/HSSkyBoy/LSPlt) (fork of [LSPosed/LSPlt](https://github.com/LSPosed/LSPlt)): PLT/GOT hooking libraries
- [xz-embedded](https://github.com/tukaani-project/xz-embedded): `.gnu_debugdata` decompression

## License

Licensed under the [GNU General Public License v3.0](LICENSE).
