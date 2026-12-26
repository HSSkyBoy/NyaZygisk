<div align="center">

# NyaZygisk

**面向 APatch、KernelSU 与 Magisk 的开源 Zygisk 实现**

[![Release](https://img.shields.io/github/v/release/HSSkyBoy/NyaZygisk?label=Release&logo=github)](https://github.com/HSSkyBoy/NyaZygisk/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/HSSkyBoy/NyaZygisk/total?label=Downloads)](https://github.com/HSSkyBoy/NyaZygisk/releases)
[![License](https://img.shields.io/github/license/HSSkyBoy/NyaZygisk?logo=gnu)](LICENSE)
[![Telegram](https://img.shields.io/badge/Telegram-%40NyaZygisk-blue?logo=telegram)](https://t.me/nyazygisk)

[特性](#特性) · [工作原理](#工作原理) · [兼容性](#兼容性) · [安装](#安装) · [使用指南](#使用指南) · [配置参考](#配置参考) · [常见问题](#常见问题) · [构建](#构建)

[English](README.md) | 简体中文

</div>

---

NyaZygisk 是面向 APatch、KernelSU 与 Magisk 的开源 Zygisk 实现，分叉自 [JingMatrix/NeoZygisk](https://github.com/JingMatrix/NeoZygisk) 并独立维护。它在一个 GPL-3.0 模块内同时提供传统 Zygisk、Zygisk Next 与 HyperOS Runtime 三套接口，让现有模块不需要叠装多个加载器就能运行。

除了兼容性，项目的另一个重点是减少注入留下的痕迹：默认不长期追踪 `init` 进程，挂载隐藏不在 Zygote 内部执行卸载操作，模块卸载后会主动清理残留。这些处理大多在后台自动完成，安装后不需要额外设置。

## 特性

### 单模块支持多套 API

不同生态的模块可以同时使用，由同一个守护进程管理加载与 Root Companion 进程（Magisk Zygisk Companion 校验对端 UID 为 `root` / `system`，ZN Companion 校验单次会话 128-bit 令牌）。

| 接口 | 版本 | 适用的模块或场景 |
| :--- | :---: | :--- |
| Magisk Zygisk API | v5 | 为 Magisk 内置 Zygisk 编写的模块，如 LSPosed |
| Zygisk Next API | v4 | 通过 `zn_modules.txt` 声明目标的模块 |
| HyperOS Runtime API | v1 | 小米 `hyos_spawner` 启动的应用 |

在 APatch 与 KernelSU 上，原本依赖 Magisk Zygisk 的模块也可以直接使用，不需要模块作者另外适配。

### Zygisk Next 模块能力

针对 `zn_modules.txt` 模块，NyaZygisk 提供了完整的 Hook 与符号解析支持。

- **链式 inline Hook**：多个模块可以 Hook 同一个目标函数而不互相覆盖。`arm64`、`arm`、`x86_64` 使用 [Dobby](https://github.com/LSPosed/Dobby)，`riscv64` 使用 [rv64hook](https://github.com/eirv/riscv64-inline-hook)。
- **可切换的 PLT/GOT Hook 引擎**：在 `arm64`、`arm`、`x86_64` 上默认使用 [YukiPLT](https://github.com/Rouyashiki/YukiPLT)，以原子操作改写表项并立即恢复 RELRO 只读保护（单个目标失败时自动回退至 LSPlt）；个别模块出现兼容性问题时，可以在 WebUI 中改用 [ByteHook](https://github.com/bytedance/bhook) 或加固版 [LSPlt](https://github.com/HSSkyBoy/LSPlt)。`riscv64` 平台的 PLT/GOT Hook 一律使用 LSPlt。
- **ELF 符号解析**：支持跨库查找符号；系统库的符号表被裁剪时，会解压 `.gnu_debugdata` 继续查找。
- **受管理的 ZN Companion 进程**：以 Root 身份运行的 ZN Companion 由 `zygiskd` 统一托管，连接时校验单次会话 128-bit 令牌与模块库正规路径。

### 不止于 Zygote

有些功能需要进入并非从 Zygote 分裂出来的进程，NyaZygisk 为此提供两条路径。

- **原生服务注入**：按 `zn_modules.txt` 中的 `name=` 或 `path=` 规则，按需注入由 `init` 启动的原生服务，例如 `artd`、lazy HAL 与系统守护进程，并能解析 APEX 中的符号链接路径。
- **HyperOS 支持**：为 `hyos_spawner` 提供应用回调与代理 Companion 连接。

### 低痕迹监控与注入

传统做法是让监控进程一直用 `ptrace` 附加在 `init` 上，这会在 `/proc/1/status` 中留下非零的 `TracerPid`。NyaZygisk 默认改用一个常驻的轻量桥接库 `libsys_bridge.so`，通过改写 `init` 的 PLT/GOT 表项得知进程启动，再用 `pidfd_open` 与 `epoll` 追踪 Zygote 退出（Linux 5.3+，更旧内核自动退回定时轮询检测）。

- 日常运行时 PID 1 保持 `TracerPid: 0`。
- 不修改 `libc.so` 的代码页，也不 Hook PID 1 的 `wait*` 调用。
- 支持标准重定位与 Android APS2 压缩重定位。
- 带有 3 秒引导超时与防卡开机哨兵保护；遇到静态链接的 `init`、引导失败或上次开机遗留的异常哨兵，以及桥接漏接 Zygote 启动时，会自动退回 `ptrace` 模式（若桥接已上报 Zygote 仅注入本身失败，达到有限次重试后会放弃并保持桥接模式，避免让 PID 1 暴露非零 `TracerPid`）。

### 卸载清理与运行时加固

模块从目标进程中卸载后，残留的记录往往比模块本身更容易被发现，因此清理是默认行为。

- **清理进程内残留**：处理 linker 的模块记录（`solist`）、栈残留、ARM64 CFI shadow、`ptrace_message`（Linux 5.3 之前内核），以及卸载动作本身留下的痕迹，不遗留悬空的 TLS/`emutls` 析构回调。
- **隔离运行文件**：工作目录位于 `/data/system_de/0/.nz`，权限为仅 root 可访问（`0700`），沿用系统原生的 `system_file` 标签，不引入自定义 SELinux 类型。
- **不固定的通信地址**：守护进程使用抽象 UNIX socket，名称每次开机重新加盐，没有固定前缀。
- **发布版静默**：`release` 构建关闭注入器日志，并使用中性的库 `SONAME`。

### 进阶隐藏选项

以下两项会改变模块在进程内的加载方式，可能影响稳定性，因此默认关闭。

| 选项 | 作用 | 适合什么情况 |
| :--- | :--- | :--- |
| 匿名内存 `anonymous_memory` | 应用特化后，将 `/proc/self/maps` 中的模块映射转为匿名内存 | 确认目标应用会扫描 `maps` 时 |
| 内置链接器 `custom_linker` | 不经系统链接器加载模块，避免在 `solist` 中登记 | 确认目标应用会遍历已加载库时 |

内置链接器遇到 `PT_TLS` 等不支持的特性时，会自动退回系统链接器。

### CleanNs 挂载隐藏

Root 与模块通常通过挂载覆盖系统文件，应用可以读取挂载信息来发现它们。NyaZygisk 不是在应用进程里逐个卸载，而是预先准备一份干净的挂载命名空间，让目标应用直接切换进去。

- 常驻的 `nsdaemon` 维护参考命名空间，意外退出后会自动拉起。
- 目标应用特化时通过 `setns()` 切入；只有当子 Zygote（`app_zygote` 或 `webview_zygote`）持有冲突的已打开文件时才会跳过。
- Zygote 进程内部不调用 `umount()` 或 `umount2()`，自身的挂载表保持原样，避免 `/product` 资源覆盖或字体引起的崩溃。
- Android 17 起存在 `/system/bin/zygote_next` 的设备上，保留 KernelSU 的 `kernel_umount`，处理绕过 `app_process` 的原生孤立服务。

### 离线 WebUI

日常操作不需要终端。WebUI 随模块打包，离线可用，支持浅色与深色主题，并通过 `locales/*.json` 提供 13 种语言（支持跟随系统或在语言弹窗中切换）。

| 分页 | 内容 |
| :--- | :--- |
| 概览 | 监控、Zygote 与守护进程状态；设备、系统、内核、SDK、ABI 信息；已启用模块及其类型、Companion 与目标进程 |
| 应用排除 | 搜索用户应用、按「全部」或「已排除」筛选、共用 UID 联动、「需重启应用」提示、「同时卸载模块挂载」开关 |
| 设置 | 隐藏选项、监控方式、PLT Hook 引擎、语言切换、一键复制诊断摘要 |

### 开机后属性伪装

模块在系统开机完成后，用 `resetprop` 改写一组与 Bootloader 和系统完整性相关的属性。延后执行是为了让早期启动的 ADB 调试，以及指纹、TEE 等厂商服务，先基于真实状态完成初始化。具体规则见[属性伪装](#属性伪装)。

## 工作原理

```mermaid
flowchart TD
    init["init (PID 1)"] -->|"libsys_bridge.so 桥接（失败时退回 ptrace）"| daemon["zygiskd（Rust 守护进程）"]
    daemon --> ns["nsdaemon：干净的挂载命名空间"]
    daemon --> zygote["Zygote：Zygisk API v5 + ZN API v4"]
    daemon --> hyos["hyos_spawner：HyperOS Runtime API v1"]
    daemon --> svc["init 原生服务：ZN API v4"]
    ns -.->|"应用特化时 setns() 切入"| zygote
```

1. **开机**：模块让 `init` 载入桥接库，并启动 Rust 编写的守护进程 `zygiskd`。
2. **监控**：桥接库在进程启动前发出通知；`zygiskd` 据此判断是否为 Zygote、`hyos_spawner` 或 `zn_modules.txt` 指定的服务。
3. **注入**：对匹配的目标完成注入。
4. **加载模块**：应用从 Zygote 分裂出来时，加载对应模块并连接需要的 Companion。
5. **隔离**：在 DenyList 或排除列表中的应用，切入干净的挂载命名空间。

与其他实现的详细差异见[架构与各实现详细对比](https://nkbe.top/posts/zygisk-implementations-compare/)。

## 兼容性

| 项目 | 支持范围 |
| :--- | :--- |
| Android | 7.1 (API 25) 至 18 Beta 2（已实测支持），含 GrapheneOS 与各家 OEM 的 Zygote 签名 |
| 架构 | `arm64-v8a`、`armeabi-v7a`、`x86_64`、`riscv64`，支持 16 KB 页大小与 ARM64 BTI/PAC |
| 内核 | Linux 3.4 至 6.12（`< 3.17` 无 `memfd_create` 与 `< 5.3` 无 `pidfd_open` 时走旧内核兼容路径） |
| APatch | 10762 及以上 |
| KernelSU | 内核 20000 及以上，且 `ksud` 20000 及以上（v2.0+）；支持 LKM late-load 与模拟软重启 |
| Magisk | 26400 及以上，并关闭内置 Zygisk |
| 厂商运行时 | 小米 HyperOS `hyos_spawner` |

> **关于 32 位应用**：在 64 位设备上，NyaZygisk 只注入 64 位 Zygote，因此 32 位应用不会加载任何 Zygisk 模块。`armeabi-v7a` 版本用于纯 32 位设备。

## 安装

### 安装前检查

- 移除其他 Zygisk 实现，包括 NeoZygisk、ReZygisk 与 Zygisk Next。
- 设备上只保留一种 Root 方案。
- Magisk 用户需要关闭内置 Zygisk。
- Root 管理器版本符合[兼容性](#兼容性)中的要求。

### 安装步骤

1. 从 [GitHub Releases](https://github.com/HSSkyBoy/NyaZygisk/releases/latest) 下载最新的 `release` 包。`debug` 包日志较多，只建议在收集问题日志时使用。
2. 在 APatch、KernelSU 或 Magisk 管理器中刷入。不支持在 Recovery 中安装。
3. 重启设备。
4. 打开模块 WebUI 或查看模块描述，确认监控、Zygote 与守护进程都运行正常。

### 更新与卸载

更新方式与安装相同，刷入新版本后必须重启。免重启的热安装只适用于 KernelSU 临时 Root (late-load) 下的全新安装。

卸载请直接在 Root 管理器中移除模块。卸载脚本会删除工作目录，其中的 WebUI 设置与 `spoof.prop` 也会一并清除，需要保留请先备份。

## 使用指南

### 按 Root 管理器设置

| Root 管理器 | 建议 |
| :--- | :--- |
| KernelSU / SukiSU | 关闭「默认卸载模块」，改在 WebUI 中用「应用排除」逐个指定 |
| APatch / FolkPatch | 用 WebUI「应用排除」，或管理器的逐应用「卸载模块」开关 |
| Magisk | 用「配置排除列表」或 WebUI；保持「遵守排除列表」关闭 |

KernelSU 与 SukiSU 的全局默认卸载会把所有非 Root 应用都标记为 DenyList，一刀切的卸载可能让模块覆盖层失效，或影响依赖 DenyList 做判断的模块。Magisk 的「遵守排除列表」则是 Magisk 自己的机制，与 NyaZygisk 相互独立，开启后可能与挂载隐藏冲突。

### DenyList 与应用排除

两者名称接近，但解决的问题不同：DenyList 负责隐藏挂载，应用排除负责阻止模块加载。

| 设置方式 | 隐藏挂载 | 加载模块 |
| :--- | :---: | :---: |
| 仅 DenyList | 是 | 是 |
| 应用排除（默认同时卸载模块挂载） | 是 | 否 |
| 应用排除，关闭「同时卸载模块挂载」 | 否 | 否 |

如果应用需要继续使用某个模块，只是不该看到挂载，请用 DenyList。如果应用与任何模块都不需要打交道，请用应用排除。

`exclude_unmount` 对 `exclude_apps` 中的所有应用全局生效，并覆盖 Root 管理器的 DenyList / 默认卸载策略（决定是否切入 Clean 命名空间）。在 Android 17+（存在 `/system/bin/zygote_next`）下，保留的 KernelSU `kernel_umount` 仍会独立运行，如需关闭请在 KernelSU 管理器或应用配置中调整。

应用排除会连同共用 UID 的应用与孤立服务一起处理。系统应用，以及与系统应用包共用 UID 的应用无法排除。

### 打开 WebUI

KernelSU、SukiSU、APatch 与 FolkPatch 可以直接从管理器打开。Magisk 管理器没有模块 WebUI，请借助 WebUI X 或 MMRL。各分页的操作说明见 [WebUI 使用说明](https://nkbe.top/posts/nyazygisk-webui-guide/)。

## 配置参考

WebUI 中的设置保存在 `/data/system_de/0/.nz/config.prop`，也可以手动编辑。一般用户保持默认即可。

| 键 | 默认值 | 生效时机 | 说明 |
| :--- | :---: | :--- | :--- |
| `init_agent` | `1` | 重启后 | 使用 `init` 桥接监控。设为 `0` 强制使用 `ptrace` |
| `plt_engine` | `yukiplt` | 重启后 | `arm64`/`arm`/`x86_64` 上 ZN 模块的 PLT Hook 引擎：`yukiplt`、`bytehook` 或 `lsplt`（`riscv64` 一律使用 `lsplt`） |
| `anonymous_memory` | `0` | 重启后 | 实验性。将模块映射转为匿名内存 |
| `custom_linker` | `0` | 重启后 | 实验性。用内置 ELF 链接器加载模块 |
| `exclude_apps` | 空 | 应用下次启动 | 要排除的应用包名，以逗号分隔 |
| `exclude_unmount` | `1` | 应用下次启动 | 排除的应用是否同时隐藏模块挂载（覆盖 Root 管理器的 DenyList / 默认卸载设置） |

### 属性伪装

规则保存在 `/data/system_de/0/.nz/spoof.prop`，每行一个 `键=值`，以 `#` 开头的行会被忽略。脚本最多等待开机完成 120 秒，超时则本次不做改写。

默认规则涵盖以下几类：

- Bootloader 锁定状态与验证启动状态。
- 构建类型、签名标签与调试相关标记。
- 启动模式与 VBMeta 信息。
- MIUI、Realme、OPlus 与三星的部分专属属性。

厂商专属属性只在系统原本就有时改写，不会凭空新增其他品牌的属性。如果文件中没有指定 `ro.boot.vbmeta.digest`，而系统现值无效，脚本会生成一个随机值。

更新模块不会覆盖你修改过的文件。要停用属性伪装，请清空文件或注释掉所有行后重启。直接删除文件的话，下次更新模块时默认规则会重新写入。

## 常见问题

### 能和 Zygisk Next、ReZygisk 一起安装吗？

不能。同一时间只应保留一个 Zygisk 实现。

### 为什么 32 位应用没有加载模块？

64 位设备上只注入 64 位 Zygote，这是目前的设计限制，而且 32 位应用很快就会被历史淘汰。

### 加入了 DenyList，为什么模块还在生效？

DenyList 只隐藏挂载。要阻止模块加载，请使用应用排除。

### 需要打开匿名内存或内置链接器吗？

一般不需要。只在确认目标应用会扫描相关痕迹时开启，出现异常就先关掉。

### 能保证通过所有检测吗？

不能。隐藏效果取决于机型、系统与检测方案，**任何 Zygisk 实现都无法保证这一点**。

## 故障排查

| 现象 | 处理方法 |
| :--- | :--- |
| WebUI 显示「未运行」或「状态未知」 | 检查是否装了其他 Zygisk 实现、Magisk 内置 Zygisk 是否关闭、刷入后是否重启 |
| 提示找不到 WebUI 桥接接口 | 改用 KernelSU、APatch、MMRL 或 WebUI X 打开 |
| 排除后仍加载模块 | 强制停止应用后重新打开，留意「需重启应用」标记 |
| 排除开关呈灰色 | 该应用与系统应用包共用 UID，无法排除 |
| 改设置后闪退或 SystemUI 异常 | 关闭 `anonymous_memory` 与 `custom_linker` 后重启 |
| 出现 `Monitor: NO` | 同上；仍未恢复时，将 `init_agent` 设为 `0` 测试 |
| 更新后行为仍像旧版本 | 重启设备 |

### 反馈问题

请到 [GitHub Issues](https://github.com/HSSkyBoy/NyaZygisk/issues) 反馈，并附上：

1. WebUI「复制诊断」生成的摘要，内含版本、环境、状态、设置与已启用模块。
2. 问题的重现步骤。
3. 能稳定重现时，附上 `debug` 包的日志。

## 构建

```sh
git clone --recurse-submodules https://github.com/HSSkyBoy/NyaZygisk.git
cd NyaZygisk
./gradlew zipRelease
```

所需的 JDK、Android SDK/NDK 与 Rust 工具链版本见 [CI 脚本](.github/workflows/ci.yml)。

## 社区

- Telegram 频道：[@NyaZygisk](https://t.me/nyazygisk)
- 问题反馈：[GitHub Issues](https://github.com/HSSkyBoy/NyaZygisk/issues)

## 致谢

- [NeoZygisk](https://github.com/JingMatrix/NeoZygisk)：上游基础项目
- [XiaoTong6666/NeoZygisk](https://github.com/XiaoTong6666/NeoZygisk)：[XiaoTong6666](https://github.com/XiaoTong6666) 的 `init` 生命周期桥接协议、`ZygoteRecovery` 状态机与 `ElfImage` 边界校验设计
- [Magisk](https://github.com/topjohnwu/Magisk)：Android Root 与 Zygisk 基石
- [ZygiskNext](https://github.com/Dr-TSNG/ZygiskNext)：原版 Zygisk Next 架构与 API
- [ZNNext](https://github.com/VeryBaaad/ZNNext)：独立的 Zygisk Next API 参考实现
- [Dobby](https://github.com/LSPosed/Dobby) 与 [rv64hook](https://github.com/eirv/riscv64-inline-hook)：inline Hook 引擎
- [YukiPLT](https://github.com/Rouyashiki/YukiPLT)、[ByteHook](https://github.com/bytedance/bhook) 与 [HSSkyBoy/LSPlt](https://github.com/HSSkyBoy/LSPlt)（分叉自 [LSPosed/LSPlt](https://github.com/LSPosed/LSPlt)）：PLT/GOT Hook 库
- [xz-embedded](https://github.com/tukaani-project/xz-embedded)：`.gnu_debugdata` 解压

## 许可证

本项目基于 [GNU General Public License v3.0](LICENSE) 开源。
