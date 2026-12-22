const PROP_PATH = "/data/system_de/0/.nz/module.prop";
const CONFIG_PATH = "/data/system_de/0/.nz/config.prop";
const CONFIG_DIR = "/data/system_de/0/.nz";
const MODULE_BIN_DIR = "/data/adb/modules/zygisksu/bin";
const PACKAGES_LIST_PATH = "/data/system/packages.list";
const MODULE_MARKER = "@@NZMOD@@ ";
const LANG_STORAGE_KEY = "nyazygisk.lang";
const PENDING_STORAGE_KEY = "nyazygisk.pending_restart";
const GOOD_STATUSES = new Set(["running", "injected", "tracing", "agent"]);
const BAD_STATUSES = new Set(["stopped", "exited", "crashed", "not_injected"]);
const ALLOWED_CONFIG_KEYS = new Set([
  "anonymous_memory",
  "custom_linker",
  "init_agent",
  "plt_engine",
  "exclude_apps",
  "exclude_unmount",
]);
const PACKAGE_RE = /^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)+$/;
const ALLOWED_EXTERNAL_URLS = new Set([
  "https://t.me/nyazygisk",
  "https://github.com/HSSkyBoy/NyaZygisk",
]);

const I18N = {
  en: {
    language: "Language",
    tabs: "Tabs",
    tab_overview: "Overview",
    tab_apps: "Exclusion",
    tab_settings: "Settings",
    info: "Device & environment",
    modules: "Active modules",
    settings: "Settings",
    settings_hint: "Runtime hiding, hooking engine, diagnostics, and links.",
    section_runtime: "Runtime & hiding",
    section_preferences: "Preferences",
    section_diagnostics: "Diagnostics",
    section_community: "Community & about",
    monitor: "Monitor",
    zygote: "Zygote",
    daemon: "Daemon",
    root: "Root",
    rom: "System",
    kernel: "Kernel",
    sdk: "Android SDK",
    abi: "ABI",
    running: "Running",
    tracing: "Tracing",
    agent: "Bridge",
    stopped: "Stopped",
    exited: "Exited",
    injected: "Injected",
    not_injected: "Not injected",
    crashed: "Crashed",
    unknown: "Unknown",
    status_ok: "All systems working",
    status_ok_hint: "Every component is injected and running",
    status_ok_agent_hint: "Every component is injected; init lifecycle bridge active",
    status_warn: "Partially working",
    status_warn_hint: "Some components are not running; modules may not load",
    status_down: "Not working",
    status_down_hint: "Zygisk is not active. Try rebooting the device",
    status_unknown: "Status unknown",
    status_unknown_hint: "The current status could not be read",
    reload: "Reload",
    modules_none: "No active Zygisk modules",
    target: "Target",
    by_author: "by",
    reloaded: "Reloaded",
    saved: "Saved",
    copied: "Copied",
    diag_copied: "Diagnostic summary copied",
    link_copied: "Link copied",
    copy_failed: "Copy failed",
    open_failed: "Unable to open link; copied to clipboard",
    load_failed: "Failed to read module status",
    save_failed: "Failed to save setting",
    bridge_missing: "No supported WebUI bridge detected",
    anonymous_memory: "Anonymous memory",
    anonymous_memory_hint: "Convert module mappings to anonymous memory after specialization (takes effect after reboot; disable if stability issues occur)",
    custom_linker: "Custom linker",
    experimental: "Experimental",
    custom_linker_hint: "Load modules with the built-in ELF loader instead of the system linker (takes effect after reboot)",
    init_agent: "Init lifecycle bridge",
    init_agent_hint: "Monitor init exec* via socket bridge with pidfd tracking (default; disable to fall back to ptrace on next reboot)",
    plt_engine: "PLT hook engine",
    plt_engine_hint: "PLT/GOT hook backend for ZN modules (takes effect after reboot)",
    copy_diag: "Diagnostics",
    copy_diag_title: "Copy diagnostic summary",
    copy_diag_hint: "Copy version, environment, status, settings, and active modules for issue reports",
    telegram_channel: "Telegram Channel",
    telegram_hint: "Releases, announcements, and community updates",
    github_repo: "GitHub Repository",
    github_hint: "Open-source code (GPL-3.0) and issue tracker",
    copy_link: "Copy link",
    app_exclude: "App exclusion",
    app_exclude_hint: "Skip Zygisk modules for checked user apps (takes effect on next launch).",
    exclude_unmount: "Unmount for excluded apps",
    exclude_unmount_hint: "Hide module mounts via clean namespace. KSU / SukiSU: turn off \"Unmount by default\" and manage here.",
    search_apps: "Search name or package",
    clear_search: "Clear search",
    user_apps: "User apps",
    filter_all: "All",
    filter_excluded: "Excluded",
    apps_loading: "Loading apps…",
    apps_failed: "Failed to list apps",
    apps_none: "No user apps",
    apps_no_match: "No matching apps",
    pending_restart: "Restart app",
    shared_uid: "Shares a UID with {n} other package(s); they switch together",
    shared_uid_system: "Shares a UID with a system package and cannot be excluded",
  },
  "zh-Hant": {
    language: "語言",
    tabs: "分頁",
    tab_overview: "總覽",
    tab_apps: "應用排除",
    tab_settings: "設定",
    info: "裝置與環境",
    modules: "已啟用模組",
    settings: "設定",
    settings_hint: "執行期隱蔽、Hook 引擎、診斷工具與官方連結。",
    section_runtime: "執行期與隱蔽",
    section_preferences: "偏好設定",
    section_diagnostics: "診斷與除錯",
    section_community: "社群與關於",
    monitor: "監控",
    zygote: "Zygote",
    daemon: "守護程序",
    root: "Root 方案",
    rom: "系統",
    kernel: "核心",
    sdk: "Android SDK",
    abi: "ABI",
    running: "執行中",
    tracing: "追蹤中",
    agent: "橋接中",
    stopped: "已停止",
    exited: "已退出",
    injected: "已注入",
    not_injected: "未注入",
    crashed: "已崩潰",
    unknown: "未知",
    status_ok: "運作正常",
    status_ok_hint: "所有元件已注入並在執行",
    status_ok_agent_hint: "所有元件已注入，Init 生命週期橋接運作中",
    status_warn: "部分異常",
    status_warn_hint: "有元件未在執行，模組可能無法載入",
    status_down: "未運作",
    status_down_hint: "Zygisk 未啟用，請嘗試重新開機",
    status_unknown: "狀態未知",
    status_unknown_hint: "無法讀取目前狀態",
    reload: "重新整理",
    modules_none: "沒有已啟用的 Zygisk 模組",
    target: "目標",
    by_author: "作者",
    reloaded: "已重新整理",
    saved: "已儲存",
    copied: "已複製",
    diag_copied: "已複製診斷摘要",
    link_copied: "已複製連結",
    copy_failed: "複製失敗",
    open_failed: "無法開啟連結，已複製到剪貼簿",
    load_failed: "讀取模組狀態失敗",
    save_failed: "儲存設定失敗",
    bridge_missing: "找不到支援的 WebUI 橋接介面",
    anonymous_memory: "匿名記憶體",
    anonymous_memory_hint: "特化後將模組映射轉為匿名記憶體（重開機後生效；若遇穩定性問題請先關閉）",
    custom_linker: "自訂鏈接器",
    experimental: "實驗性",
    custom_linker_hint: "改以內建 ELF 載入器載入模組，不經過系統連結器（重開機後生效）",
    init_agent: "Init 生命週期橋接",
    init_agent_hint: "透過 Socket 橋接監控 init 的 exec* 並以 pidfd 追蹤退出（預設開啟；關閉後下次重開機回退至 ptrace）",
    plt_engine: "PLT Hook 引擎",
    plt_engine_hint: "ZN 模組使用的 PLT/GOT Hook 後端（重開機後生效）",
    copy_diag: "複製診斷",
    copy_diag_title: "複製診斷摘要",
    copy_diag_hint: "一鍵複製版本、環境、狀態、設定與已啟用模組，方便回報問題",
    telegram_channel: "Telegram 頻道",
    telegram_hint: "版本發佈、更新公告與社群交流",
    github_repo: "GitHub 倉庫",
    github_hint: "開源程式碼（GPL-3.0）與問題追蹤",
    copy_link: "複製連結",
    app_exclude: "應用排除",
    app_exclude_hint: "勾選的使用者應用不載入 Zygisk 模組（下次啟動生效）。",
    exclude_unmount: "同時卸載模組掛載",
    exclude_unmount_hint: "隱藏模組掛載。KSU / SukiSU 建議關閉「預設解除掛載」，改由此處管理。",
    search_apps: "搜尋名稱或套件名",
    clear_search: "清除搜尋",
    user_apps: "使用者應用",
    filter_all: "全部",
    filter_excluded: "已排除",
    apps_loading: "正在載入應用…",
    apps_failed: "無法取得應用清單",
    apps_none: "沒有使用者應用",
    apps_no_match: "沒有符合的應用",
    pending_restart: "需重啟應用",
    shared_uid: "與另外 {n} 個套件共用 UID，會一起切換",
    shared_uid_system: "與系統套件共用 UID，無法排除",
  },
  "zh-Hans": {
    language: "语言",
    tabs: "标签页",
    tab_overview: "概览",
    tab_apps: "应用排除",
    tab_settings: "设置",
    info: "设备与环境",
    modules: "已启用模块",
    settings: "设置",
    settings_hint: "运行时隐蔽、Hook 引擎、诊断工具与官方链接。",
    section_runtime: "运行时与隐蔽",
    section_preferences: "偏好设置",
    section_diagnostics: "诊断与调试",
    section_community: "社区与关于",
    monitor: "监控",
    zygote: "Zygote",
    daemon: "守护进程",
    root: "Root 方案",
    rom: "系统",
    kernel: "内核",
    sdk: "Android SDK",
    abi: "ABI",
    running: "运行中",
    tracing: "追踪中",
    agent: "桥接中",
    stopped: "已停止",
    exited: "已退出",
    injected: "已注入",
    not_injected: "未注入",
    crashed: "已崩溃",
    unknown: "未知",
    status_ok: "运行正常",
    status_ok_hint: "所有组件已注入并在运行",
    status_ok_agent_hint: "所有组件已注入，Init 生命周期桥接运行中",
    status_warn: "部分异常",
    status_warn_hint: "有组件未在运行，模块可能无法加载",
    status_down: "未运行",
    status_down_hint: "Zygisk 未启用，请尝试重启设备",
    status_unknown: "状态未知",
    status_unknown_hint: "无法读取当前状态",
    reload: "刷新",
    modules_none: "没有已启用的 Zygisk 模块",
    target: "目标",
    by_author: "作者",
    reloaded: "已刷新",
    saved: "已保存",
    copied: "已复制",
    diag_copied: "已复制诊断摘要",
    link_copied: "已复制链接",
    copy_failed: "复制失败",
    open_failed: "无法打开链接，已复制到剪贴板",
    load_failed: "读取模块状态失败",
    save_failed: "保存设置失败",
    bridge_missing: "找不到支持的 WebUI 桥接接口",
    anonymous_memory: "匿名内存",
    anonymous_memory_hint: "特化后将模块映射转为匿名内存（重启后生效；若遇稳定性问题请先关闭）",
    custom_linker: "自定义链接器",
    experimental: "实验性",
    custom_linker_hint: "改用内置 ELF 加载器加载模块，不经过系统链接器（重启后生效）",
    init_agent: "Init 生命周期桥接",
    init_agent_hint: "通过 Socket 桥接监控 init 的 exec* 并以 pidfd 追踪退出（默认开启；关闭后下次重启回退至 ptrace）",
    plt_engine: "PLT Hook 引擎",
    plt_engine_hint: "ZN 模块使用的 PLT/GOT Hook 后端（重启后生效）",
    copy_diag: "复制诊断",
    copy_diag_title: "复制诊断摘要",
    copy_diag_hint: "一键复制版本、环境、状态、设置与已启用模块，方便反馈问题",
    telegram_channel: "Telegram 频道",
    telegram_hint: "版本发布、更新公告与社区交流",
    github_repo: "GitHub 仓库",
    github_hint: "开源代码（GPL-3.0）与问题追踪",
    copy_link: "复制链接",
    app_exclude: "应用排除",
    app_exclude_hint: "勾选的用户应用不加载 Zygisk 模块（下次启动生效）。",
    exclude_unmount: "同时卸载模块挂载",
    exclude_unmount_hint: "隐藏模块挂载。KSU / SukiSU 建议关闭「默认卸载模块」，改由此处管理。",
    search_apps: "搜索名称或包名",
    clear_search: "清除搜索",
    user_apps: "用户应用",
    filter_all: "全部",
    filter_excluded: "已排除",
    apps_loading: "正在加载应用…",
    apps_failed: "无法获取应用列表",
    apps_none: "没有用户应用",
    apps_no_match: "没有匹配的应用",
    pending_restart: "需重启应用",
    shared_uid: "与另外 {n} 个应用包共用 UID，会一起切换",
    shared_uid_system: "与系统应用包共用 UID，无法排除",
  },
};

let currentLang = pickInitialLanguage();
let currentTab = "overview";
let currentPltEngine = "yukiplt";
let toastTimer = null;
let refreshing = false;
let refreshGeneration = 0;
// Last successful status snapshot, kept so a language switch re-renders without a shell round trip.
let snapshot = null;

// User apps as { pkg, label, appId }, plus every installed package grouped by app id.
let userApps = [];
let appIdByPkg = new Map();
let appIdGroups = new Map();
let userPackages = new Set();
let appsState = "loading";
let appFilter = "all";

// excludedApps is what the UI shows; savedExcluded is what config.prop holds.
// pendingSinceTick maps appId -> kernel starttime tick when config.prop changed while that
// app had a running process; cleared automatically once old processes exit or restart.
let excludedApps = new Set();
let savedExcluded = new Set();
let savedExcludeUnmount = true;
let runningOldestStart = new Map();
let runningNewestStart = new Map();
let pendingSinceTick = new Map();
let baselineStateByAppId = new Map();
let bootId = "";
let pendingPollTimer = null;
let procsRefreshing = false;

// Every config.prop write goes through this chain so concurrent toggles cannot clobber the
// shared temp file or each other's keys.
let configWrite = Promise.resolve();

const $ = (id) => document.getElementById(id);

document.addEventListener("DOMContentLoaded", () => {
  $("lang-select").addEventListener("click", (event) => {
    const button = event.target.closest("button[data-lang]");
    if (button && button.dataset.lang !== currentLang) {
      currentLang = button.dataset.lang;
      try {
        localStorage.setItem(LANG_STORAGE_KEY, currentLang);
      } catch (_) {
        // Storage may be unavailable in some WebViews; the choice then lasts this session.
      }
      applyTranslations();
    }
  });

  $("plt-engine-select").addEventListener("click", async (event) => {
    const button = event.target.closest("button[data-engine]");
    if (button && button.dataset.engine !== currentPltEngine) {
      const previous = currentPltEngine;
      const newEngine = button.dataset.engine;
      currentPltEngine = newEngine;
      updatePltEngineButtons();
      const result = await queueConfigWrite("plt_engine", () => newEngine);
      if (result && result.code === 0) {
        showToast("saved");
      } else {
        currentPltEngine = previous;
        updatePltEngineButtons();
        showToast("save_failed", true);
      }
    }
  });

  document.querySelector(".tabbar").addEventListener("click", (event) => {
    const button = event.target.closest("button[data-tab]");
    if (button) {
      setTab(button.dataset.tab);
    }
  });

  $("btn-reload").addEventListener("click", () => {
    refresh(true);
  });
  $("btn-copy-diag").addEventListener("click", copyDiagnostics);
  $("btn-copy-diag-settings").addEventListener("click", copyDiagnostics);

  document.querySelectorAll("button[data-url]").forEach((button) => {
    button.addEventListener("click", () => {
      openExternalUrl(button.dataset.url);
    });
  });

  document.querySelectorAll("button[data-copy-url]").forEach((button) => {
    button.addEventListener("click", async () => {
      const ok = await copyText(button.dataset.copyUrl);
      showToast(ok ? "link_copied" : "copy_failed", !ok);
    });
  });

  $("anonymous-memory").addEventListener("change", (event) => {
    saveToggle(event.target, "anonymous_memory");
  });
  $("custom-linker").addEventListener("change", (event) => {
    saveToggle(event.target, "custom_linker");
  });
  $("init-agent").addEventListener("change", (event) => {
    saveToggle(event.target, "init_agent");
  });
  $("exclude-unmount").addEventListener("change", (event) => {
    saveExcludeUnmountToggle(event.target);
  });
  $("app-search").addEventListener("input", () => {
    syncSearchClear();
    renderApps();
  });
  $("app-search-clear").addEventListener("click", () => {
    $("app-search").value = "";
    syncSearchClear();
    renderApps();
    $("app-search").focus();
  });
  $("app-filter").addEventListener("click", (event) => {
    const button = event.target.closest("button[data-filter]");
    if (button) {
      appFilter = button.dataset.filter;
      renderApps();
    }
  });
  $("app-list").addEventListener("change", (event) => {
    const input = event.target;
    if (input && input.dataset && input.dataset.pkg) {
      toggleApp(input.dataset.pkg, input.checked);
    }
  });

  document.addEventListener("visibilitychange", () => {
    syncPendingPollTimer();
    if (!document.hidden && appsState === "ready") {
      refreshRunningProcs();
    }
  });
  window.addEventListener("focus", () => {
    if (appsState === "ready") {
      refreshRunningProcs();
    }
  });

  setTab(currentTab);
  syncSearchClear();
  applyTranslations();
  refresh(false);
});

function pickInitialLanguage() {
  try {
    const stored = localStorage.getItem(LANG_STORAGE_KEY);
    if (stored && I18N[stored]) {
      return stored;
    }
  } catch (_) {
    // Fall through to the browser language.
  }
  const language = navigator.language || "en";
  if (language.startsWith("zh")) {
    return /hans|cn|sg/i.test(language) ? "zh-Hans" : "zh-Hant";
  }
  return "en";
}

function t(key, vars) {
  const local = I18N[currentLang] || I18N.en;
  let text = local[key] !== undefined ? local[key] : (I18N.en[key] !== undefined ? I18N.en[key] : key);
  if (vars) {
    Object.keys(vars).forEach((name) => {
      text = text.replace(`{${name}}`, vars[name]);
    });
  }
  return text;
}

function applyTranslations() {
  document.documentElement.lang = currentLang;
  document.querySelectorAll("[data-i18n]").forEach((element) => {
    element.textContent = t(element.getAttribute("data-i18n"));
  });
  document.querySelectorAll("[data-i18n-placeholder]").forEach((element) => {
    element.placeholder = t(element.getAttribute("data-i18n-placeholder"));
  });
  document.querySelectorAll("[data-i18n-aria]").forEach((element) => {
    element.setAttribute("aria-label", t(element.getAttribute("data-i18n-aria")));
  });
  document.querySelectorAll("#lang-select button").forEach((button) => {
    button.setAttribute("aria-pressed", String(button.dataset.lang === currentLang));
  });
  updatePltEngineButtons();

  renderOverview();
  renderApps();
}

function updatePltEngineButtons() {
  document.querySelectorAll("#plt-engine-select button").forEach((button) => {
    button.setAttribute("aria-pressed", String(button.dataset.engine === currentPltEngine));
  });
}

function syncSearchClear() {
  $("app-search-clear").hidden = $("app-search").value.length === 0;
}

function setTab(tab) {
  currentTab = tab;
  $("view-overview").hidden = tab !== "overview";
  $("view-apps").hidden = tab !== "apps";
  $("view-settings").hidden = tab !== "settings";
  document.querySelectorAll(".tabbar button").forEach((button) => {
    if (button.dataset.tab === tab) {
      button.setAttribute("aria-current", "page");
    } else {
      button.removeAttribute("aria-current");
    }
  });
  window.scrollTo(0, 0);
  syncPendingPollTimer();
  if (tab === "apps" && appsState === "ready") {
    refreshRunningProcs();
  }
}

function parseProp(text) {
  const data = {};
  text.split(/\r?\n/).forEach((line) => {
    const match = line.trim().match(/^([^=]+)=(.*)$/);
    if (!match) {
      return;
    }
    data[match[1].trim()] = match[2].trim();
  });
  return data;
}

function escapeHtml(text) {
  return String(text)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function getExec() {
  const exec = window.NeoZygiskWebUi && window.NeoZygiskWebUi.exec;
  return typeof exec === "function" ? exec : null;
}

// ---------------------------------------------------------------------------
// Clipboard & External Links

async function copyText(text) {
  if (!text) return false;
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch (_) {
    // Fall through to execCommand fallback for restricted Android WebViews.
  }
  const textarea = document.createElement("textarea");
  textarea.value = text;
  textarea.setAttribute("readonly", "");
  textarea.style.position = "fixed";
  textarea.style.opacity = "0";
  textarea.style.pointerEvents = "none";
  document.body.appendChild(textarea);
  textarea.select();
  let ok = false;
  try {
    ok = document.execCommand("copy");
  } catch (_) {
    ok = false;
  }
  document.body.removeChild(textarea);
  return ok;
}

function shellQuoteArg(value) {
  if (window.NeoZygiskWebUi && typeof window.NeoZygiskWebUi.shellQuote === "function") {
    return window.NeoZygiskWebUi.shellQuote(value);
  }
  return `'${String(value).replace(/'/g, "'\\''")}'`;
}

async function openExternalUrl(url) {
  if (!ALLOWED_EXTERNAL_URLS.has(url)) {
    return;
  }
  const exec = getExec();
  if (exec) {
    try {
      const result = await exec(
        `am start -a android.intent.action.VIEW -c android.intent.category.BROWSABLE -d ${shellQuoteArg(url)} >/dev/null 2>&1`,
      );
      if (result && result.code === 0) {
        return;
      }
    } catch (_) {
      // Fall through to browser open / clipboard fallback.
    }
  }
  const opened = window.open(url, "_blank", "noopener,noreferrer");
  if (!opened) {
    await copyText(url);
    showToast("open_failed");
  }
}

function buildDiagnosticSummary() {
  const data = (snapshot && snapshot.data) || {};
  const live = (snapshot && snapshot.live) || {};
  const rootText = snapshot ? formatRootInfo(snapshot.root, data) : "unknown";
  const romText = snapshot ? formatRomInfo(snapshot.rom) : "";
  const modules = (snapshot && snapshot.modules) || [];
  const monitor = normalizeStatus(data.monitor_status);
  const zygote = getAbiStatus(data, "zygote");
  const daemon = getAbiStatus(data, "daemon");
  const abiSuffix = zygote.rawAbi || daemon.rawAbi || "";
  const liveDetails = [];
  if (live.monitor_socket) liveDetails.push(`monitor_socket=${live.monitor_socket}`);
  if (live.init_tracer_pid) liveDetails.push(`init_tracer_pid=${live.init_tracer_pid}`);
  if (live.zygote_next === "1") liveDetails.push("zygote_next=present");

  const lines = [
    "### NyaZygisk Diagnostics",
    `- Version: ${data.version || "unknown"}${data.versionCode ? ` (${data.versionCode})` : ""}`,
    `- Root: ${rootText}`,
  ];
  if (romText) {
    lines.push(`- System: ${romText}`);
  }
  lines.push(
    `- Kernel: ${data.device_kernel || "unknown"}`,
    `- Android SDK: ${data.device_sdk || "unknown"} | ABI: ${data.device_abi || "unknown"}`,
    `- Status: monitor=${monitor}${data.monitor_stop_reason ? ` (${data.monitor_stop_reason})` : ""}, zygote${abiSuffix}=${zygote.status}, daemon${abiSuffix}=${daemon.status}`,
  );
  if (liveDetails.length) {
    lines.push(`- Live: ${liveDetails.join(", ")}`);
  }
  lines.push(
    `- Config: anonymous_memory=${$("anonymous-memory").checked ? 1 : 0}, custom_linker=${$("custom-linker").checked ? 1 : 0}, init_agent=${$("init-agent").checked ? 1 : 0}, plt_engine=${currentPltEngine}, exclude_unmount=${$("exclude-unmount").checked ? 1 : 0}`,
    `- Excluded apps: ${excludedUserCount()}`,
    `- Active modules (${modules.length}):`,
  );
  if (!modules.length) {
    lines.push("  - (none)");
  } else {
    modules.forEach((mod) => {
      const tags = [mod.type === "next" ? "ZN" : "Zygisk"];
      if (mod.companion) tags.push("companion");
      if (mod.type === "next" && mod.target) tags.push(`target=${mod.target}`);
      lines.push(`  - ${mod.name}${mod.version ? ` ${mod.version}` : ""} [${tags.join(", ")}]`);
    });
  }
  return lines.join("\n");
}

async function copyDiagnostics() {
  const ok = await copyText(buildDiagnosticSummary());
  showToast(ok ? "diag_copied" : "copy_failed", !ok);
}

// ---------------------------------------------------------------------------
// Status

function normalizeStatus(status) {
  return status || "unknown";
}

function renderStatus(id, status) {
  const element = $(id);
  const normalized = normalizeStatus(status);
  element.textContent = t(normalized);
  element.className = "value";
  if (GOOD_STATUSES.has(normalized)) {
    element.classList.add("value-good");
  } else if (BAD_STATUSES.has(normalized)) {
    element.classList.add("value-danger");
  }
}

function overallTone(monitor, zygote, daemon) {
  const all = [monitor, zygote, daemon];
  if (all.every((s) => GOOD_STATUSES.has(s))) {
    return "ok";
  }
  if (BAD_STATUSES.has(monitor) || BAD_STATUSES.has(zygote)) {
    return "down";
  }
  if (all.some((s) => BAD_STATUSES.has(s))) {
    return "warn";
  }
  return "unknown";
}

function renderHero(tone, monitor, stopReason) {
  const classes = { ok: "tone-ok", warn: "tone-warn", down: "tone-down", unknown: "tone-neutral" };
  $("hero").className = `hero ${classes[tone]}`;
  $("hero-title").textContent = t(`status_${tone}`);
  const hintKey = tone === "ok" && monitor === "agent"
    ? "status_ok_agent_hint"
    : `status_${tone}_hint`;
  $("hero-sub").textContent = t(hintKey);

  const note = $("v-stop-reason");
  const showReason = Boolean(stopReason);
  if (showReason) {
    note.textContent = `monitor_stop_reason=${stopReason}`;
    note.hidden = false;
  } else {
    note.textContent = "";
    note.hidden = true;
  }
}

function getAbiStatus(data, prefix) {
  const key = Object.keys(data).find(
    (name) => name.startsWith(`${prefix}_`) && name.endsWith("_status"),
  );
  if (!key) {
    return { rawAbi: "", status: "unknown" };
  }
  return {
    rawAbi: key.slice(prefix.length + 1, -"_status".length),
    status: data[key] || "unknown",
  };
}

function formatAbiLabel(rawAbi) {
  if (!rawAbi) {
    return "";
  }
  const known = {
    "64": "64-bit",
    "32": "32-bit",
    arm64: "64-bit",
    "arm64-v8a": "64-bit",
    "x86_64": "64-bit",
    riscv64: "64-bit",
    x86: "32-bit",
    "armeabi-v7a": "32-bit",
  };
  return known[rawAbi] || rawAbi;
}

function normalizeRootName(name) {
  const normalized = String(name || "").trim();
  const names = {
    apatch: "APatch",
    folkpatch: "FolkPatch",
    kernelsu: "KernelSU",
    ksu: "KernelSU",
    magisk: "Magisk",
    sukisu: "SukiSU",
  };
  return names[normalized.toLowerCase()] || normalized;
}

function extractDaemonRootImpl(data) {
  if (!data) {
    return "";
  }
  if (typeof data === "string") {
    return data.trim();
  }
  const direct = String(data.root_implementation || "").trim();
  if (direct) {
    return direct;
  }
  for (const key of ["daemon_64_error", "daemon_32_error"]) {
    const errText = String(data[key] || "");
    const match = errText.match(/root_implementation=([^\s]+)/);
    if (match && match[1]) {
      return match[1].trim();
    }
  }
  return "";
}

function rootFamiliesMatch(daemonName, probeName) {
  const d = daemonName.toLowerCase();
  const p = probeName.toLowerCase();
  if (!d || !p || p === "unknown") {
    return false;
  }
  if (d === p) {
    return true;
  }
  if (d === "apatch" && p === "folkpatch") {
    return true;
  }
  if (d === "kernelsu" && p === "sukisu") {
    return true;
  }
  return false;
}

function formatRootInfo(rootData, dataOrFallback) {
  const probeName = normalizeRootName(rootData && rootData.root);
  const probeVersion = (rootData && (rootData.version_text || rootData.version)) || "";
  const daemonRaw = extractDaemonRootImpl(dataOrFallback);

  if (daemonRaw) {
    if (/^Invalid\(/i.test(daemonRaw)) {
      return daemonRaw;
    }
    const daemonName = normalizeRootName(daemonRaw);
    if (daemonName && daemonName !== "Unknown") {
      if (rootFamiliesMatch(daemonName, probeName)) {
        const displayName = probeName === "FolkPatch" || probeName === "SukiSU" ? probeName : daemonName;
        return probeVersion ? `${displayName} ${probeVersion}` : displayName;
      }
      return daemonName;
    }
  }

  if (!probeName || probeName === "Unknown") {
    return daemonRaw || "-";
  }
  return probeVersion ? `${probeName} ${probeVersion}` : probeName;
}

// Vendor skins report their version through their own properties; show whichever is set.
function formatRomInfo(rom) {
  const oplus = rom["ro.build.version.oplusrom.display"] || rom["ro.build.version.oplusrom"];
  if (oplus) {
    return /[a-z]{2,}/i.test(oplus) ? oplus : `ColorOS ${oplus.replace(/^V/i, "")}`;
  }
  const hyperos = rom["ro.mi.os.version.name"];
  if (hyperos) {
    return `HyperOS ${hyperos.replace(/^OS/i, "")}`;
  }
  const miui = rom["ro.miui.ui.version.name"];
  if (miui) {
    return `MIUI ${miui.replace(/^V/i, "")}`;
  }
  const oneui = Number(rom["ro.build.version.oneui"]);
  if (oneui > 0) {
    return `One UI ${Math.floor(oneui / 10000)}.${Math.floor(oneui / 100) % 100}`;
  }
  return "";
}

// ---------------------------------------------------------------------------
// Modules

// The daemon reports module ids under "name", with type/target/companion metadata.
function parseDaemonModules(data) {
  if (!data.modules_list) {
    return [];
  }
  try {
    const parsed = JSON.parse(data.modules_list);
    if (Array.isArray(parsed)) {
      return parsed.map((item) => {
        if (typeof item === "object" && item !== null) {
          return {
            id: String(item.name || "").trim(),
            type: item.type === "next" ? "next" : "zygisk",
            target: item.target ? String(item.target).trim() : "",
            companion: Boolean(item.companion),
          };
        }
        return { id: String(item).trim(), type: "zygisk", target: "", companion: false };
      }).filter((m) => m.id.length > 0);
    }
  } catch (_) {
    return data.modules_list.split(",").map((item) => ({
      id: item.trim(),
      type: "zygisk",
      target: "",
      companion: false,
    })).filter((m) => m.id.length > 0);
  }
  return [];
}

// Splits the module scan into { id, props } blocks. Markers must start a line, so a "###"
// or similar inside a module.prop description cannot break the split.
function parseModuleScan(rawText) {
  const modules = [];
  let current = null;
  rawText.split(/\r?\n/).forEach((line) => {
    if (line.startsWith(MODULE_MARKER)) {
      current = { id: line.slice(MODULE_MARKER.length).trim(), lines: [] };
      modules.push(current);
    } else if (current) {
      current.lines.push(line);
    }
  });
  return modules.filter((m) => m.id).map((m) => {
    const props = parseProp(m.lines.join("\n"));
    return {
      id: m.id,
      name: props.name || m.id,
      version: props.version || "",
      author: props.author || "",
      description: props.description || "",
    };
  });
}

// Merges the filesystem scan (names, versions, descriptions) with the daemon's view
// (ZN type, targets, companions) keyed by module id.
function mergeModules(scanned, reported) {
  const byId = new Map(reported.map((m) => [m.id, m]));
  const merged = scanned.map((mod) => {
    const info = byId.get(mod.id);
    byId.delete(mod.id);
    return {
      ...mod,
      type: info ? info.type : "zygisk",
      target: info ? info.target : "",
      companion: info ? info.companion : false,
    };
  });
  byId.forEach((info) => {
    merged.push({ id: info.id, name: info.id, version: "", author: "", description: "", ...info });
  });
  return merged;
}

function renderModules(modules) {
  const list = $("module-list");
  $("v-modules-count").textContent = String(modules.length);

  const summary = $("v-modules-summary");
  const nextCount = modules.filter((m) => m.type === "next").length;
  const zygiskCount = modules.length - nextCount;
  if (nextCount > 0 && zygiskCount > 0) {
    summary.textContent = `${zygiskCount} Zygisk · ${nextCount} ZN`;
    summary.hidden = false;
  } else {
    summary.textContent = "";
    summary.hidden = true;
  }

  if (!modules.length) {
    list.innerHTML = `<p class="empty">${escapeHtml(t("modules_none"))}</p>`;
    return;
  }

  list.innerHTML = modules.map((mod) => {
    const isNext = mod.type === "next";
    const badges = [
      `<span class="badge ${isNext ? "badge-next" : "badge-zygisk"}">${isNext ? "ZN" : "Zygisk"}</span>`,
    ];
    if (mod.companion) {
      badges.push(`<span class="badge badge-companion">Companion</span>`);
    }
    const meta = [];
    if (isNext && mod.target && mod.target !== "zygote") {
      meta.push(`<span>${escapeHtml(t("target"))}: <span class="mono">${escapeHtml(mod.target)}</span></span>`);
    }
    if (mod.author) {
      meta.push(`<span>${escapeHtml(t("by_author"))} ${escapeHtml(mod.author)}</span>`);
    }

    return `
      <article class="module">
        <div class="module-head">
          <h3 class="module-name">${escapeHtml(mod.name)}</h3>
          ${mod.version ? `<span class="module-version">${escapeHtml(mod.version)}</span>` : ""}
        </div>
        ${mod.description ? `<p class="module-desc">${escapeHtml(mod.description)}</p>` : ""}
        <div class="module-meta">${badges.join("")}${meta.join(" · ")}</div>
      </article>
    `;
  }).join("");
}

// ---------------------------------------------------------------------------
// Status command

function makeSectionBoundary() {
  const rand = Math.random().toString(36).slice(2, 10);
  return `__NZ_SEC_${Date.now().toString(36)}_${rand}__`;
}

function parseSectionOutput(stdout, boundary) {
  const sections = {};
  const prefix = `${boundary}:`;
  let currentSection = null;
  const buffer = [];

  for (const rawLine of stdout.split("\n")) {
    const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
    if (line.startsWith(prefix)) {
      if (currentSection) {
        sections[currentSection] = buffer.join("\n");
        buffer.length = 0;
      }
      const next = line.slice(prefix.length).trim();
      currentSection = next === "END" ? null : next;
    } else if (currentSection) {
      buffer.push(line);
    }
  }
  if (currentSection) {
    sections[currentSection] = buffer.join("\n");
  }

  return {
    prop: sections.PROP || "",
    root: sections.ROOT || "",
    rom: sections.ROM || "",
    config: sections.CONFIG || "",
    modules: sections.MODULES || "",
    live: sections.LIVE || "",
  };
}

function unifiedStatusCommand(boundary) {
  const b = shellQuoteArg(boundary);
  return [
    `B=${b}`,
    'dump_all() {',
    '  printf "\\n%s:PROP\\n" "$B"',
    `  cat ${PROP_PATH} 2>/dev/null || true`,
    '  printf "\\n%s:ROOT\\n" "$B"',
    '  r="Unknown"',
    '  v=""',
    '  if pidof magiskd >/dev/null 2>&1; then',
    '    r="Magisk"',
    '    for b in magisk /sbin/magisk /system/bin/magisk /debug_ramdisk/magisk; do',
    '      if command -v "$b" >/dev/null 2>&1 || [ -x "$b" ]; then',
    '        v=$("$b" -v 2>/dev/null | head -n 1)',
    '        [ -n "$v" ] && break',
    '      fi',
    '    done',
    '  elif pidof fpd >/dev/null 2>&1 || command -v fpd >/dev/null 2>&1; then',
    '    r="FolkPatch"',
    '    for b in fpd apd /data/adb/apd; do',
    '      if command -v "$b" >/dev/null 2>&1 || [ -x "$b" ]; then',
    '        v=$("$b" -V 2>/dev/null | head -n 1)',
    '        [ -n "$v" ] && break',
    '      fi',
    '    done',
    '  elif pidof apd >/dev/null 2>&1 || [ -x /data/adb/apd ]; then',
    '    r="APatch"',
    '    for b in apd /data/adb/apd; do',
    '      if command -v "$b" >/dev/null 2>&1 || [ -x "$b" ]; then',
    '        v=$("$b" -V 2>/dev/null | head -n 1)',
    '        [ -n "$v" ] && break',
    '      fi',
    '    done',
    '  elif command -v ksud >/dev/null 2>&1 || [ -x /data/adb/ksu/bin/ksud ] || [ -d /data/adb/ksu ]; then',
    '    r="KernelSU"',
    '    for b in ksud /data/adb/ksu/bin/ksud; do',
    '      if command -v "$b" >/dev/null 2>&1 || [ -x "$b" ]; then',
    '        v=$("$b" -V 2>/dev/null | head -n 1)',
    '        [ -n "$v" ] && break',
    '      fi',
    '    done',
    '    case "$v" in *[Ss][Uu][Kk][Ii][Ss][Uu]*) r="SukiSU" ;; esac',
    '  fi',
    '  printf "root=%s\\n" "$r"',
    '  [ -n "$v" ] && printf "version_text=%s\\n" "$v"',
    '  printf "\\n%s:ROM\\n" "$B"',
    '  for p in ro.build.version.oplusrom.display ro.build.version.oplusrom ro.mi.os.version.name ro.miui.ui.version.name ro.build.version.oneui; do',
    '    v=$(getprop "$p")',
    '    [ -n "$v" ] && printf "%s=%s\\n" "$p" "$v"',
    '  done',
    '  printf "\\n%s:CONFIG\\n" "$B"',
    `  cat ${CONFIG_PATH} 2>/dev/null || true`,
    '  printf "\\n%s:MODULES\\n" "$B"',
    '  for d in /data/adb/modules/*; do',
    '    [ -d "$d" ] || continue',
    '    [ -f "$d/disable" ] && continue',
    '    [ -f "$d/remove" ] && continue',
    '    has_zy=0',
    '    if [ -f "$d/zygisk/arm64-v8a.so" ] || [ -f "$d/zygisk/armeabi-v7a.so" ] || [ -f "$d/zygisk/x86_64.so" ] || [ -f "$d/zygisk/x86.so" ] || [ -f "$d/zygisk/riscv64.so" ] || [ -f "$d/zn_modules.txt" ]; then',
    '      has_zy=1',
    '    fi',
    '    [ "$has_zy" -eq 1 ] || continue',
    `    printf "${MODULE_MARKER}%s\\n" "\${d##*/}"`,
    '    cat "$d/module.prop" 2>/dev/null || true',
    '    printf "\\n"',
    '  done',
    '  printf "\\n%s:LIVE\\n" "$B"',
    '  _zd=""',
    `  if [ -x ${MODULE_BIN_DIR}/zygiskd64 ]; then _zd=${MODULE_BIN_DIR}/zygiskd64; elif [ -x ${MODULE_BIN_DIR}/zygiskd32 ]; then _zd=${MODULE_BIN_DIR}/zygiskd32; fi`,
    '  if [ -n "$_zd" ]; then',
    '    "$_zd" status 2>/dev/null | while IFS= read -r _l || [ -n "$_l" ]; do',
    '      case "$_l" in monitor_socket=*|init_tracer_pid=*) printf "%s\\n" "$_l" ;; esac',
    '    done',
    '  fi',
    '  [ -x /system/bin/zygote_next ] && printf "zygote_next=1\\n"',
    '  printf "\\n%s:END\\n" "$B"',
    '}',
    'dump_all',
  ].join("\n");
}

// ---------------------------------------------------------------------------
// Refresh

function showToast(key, isError = false) {
  const toast = $("toast");
  toast.textContent = t(key);
  toast.className = `toast${isError ? " error" : ""}`;
  if (toastTimer) {
    clearTimeout(toastTimer);
  }
  toastTimer = setTimeout(() => {
    toast.className = "toast hidden";
  }, isError ? 2600 : 1400);
}

function setLoading(loading) {
  refreshing = loading;
  $("btn-reload").disabled = loading;
  $("btn-reload").classList.toggle("loading", loading);
}

async function refresh(showSuccessToast) {
  if (refreshing) {
    return;
  }
  const exec = getExec();
  if (!exec) {
    snapshot = null;
    appsState = "failed";
    renderOverview();
    renderApps();
    showToast("bridge_missing", true);
    return;
  }

  const generation = ++refreshGeneration;
  setLoading(true);
  try {
    // Never read config.prop while a write is still in flight.
    await configWrite;
    if (generation !== refreshGeneration) {
      return;
    }
    const writeBeforeRead = configWrite;
    const boundary = makeSectionBoundary();
    const result = await exec(unifiedStatusCommand(boundary));
    if (generation !== refreshGeneration) {
      return;
    }
    if (result.code !== 0 && !result.stdout) {
      snapshot = null;
      renderOverview();
      showToast(String(result.stderr).includes("No supported") ? "bridge_missing" : "load_failed", true);
      return;
    }

    const sections = parseSectionOutput(result.stdout, boundary);
    const data = parseProp(sections.prop);
    const live = parseProp(sections.live);
    if (live.monitor_socket === "dead" && GOOD_STATUSES.has(data.monitor_status)) {
      data.monitor_status = "stopped";
      data.monitor_stop_reason = data.monitor_stop_reason || "monitor_socket_dead";
    }
    snapshot = {
      data,
      live,
      root: parseProp(sections.root),
      rom: parseProp(sections.rom),
      modules: mergeModules(parseModuleScan(sections.modules), parseDaemonModules(data)),
    };
    renderOverview();

    // A toggle queued while the status command ran is newer than what it read, so keep
    // the UI state instead of overwriting it with the stale config.prop snapshot.
    if (configWrite === writeBeforeRead) {
      const config = parseProp(sections.config);
      $("anonymous-memory").checked = config.anonymous_memory === "1";
      $("custom-linker").checked = config.custom_linker === "1";
      $("init-agent").checked = config.init_agent !== "0";
      savedExcludeUnmount = config.exclude_unmount !== "0";
      $("exclude-unmount").checked = savedExcludeUnmount;
      currentPltEngine = ["yukiplt", "bytehook", "lsplt"].includes(config.plt_engine)
        ? config.plt_engine
        : "yukiplt";
      updatePltEngineButtons();
      savedExcluded = new Set(
        (config.exclude_apps || "").split(",").map((p) => p.trim()).filter(Boolean),
      );
      excludedApps = new Set(savedExcluded);
    }

    if (appsState !== "ready" || showSuccessToast) {
      await loadApps(generation);
    } else {
      await refreshRunningProcs();
      if (generation !== refreshGeneration) {
        return;
      }
      renderApps();
    }

    if (showSuccessToast && generation === refreshGeneration) {
      showToast("reloaded");
    }
  } finally {
    if (generation === refreshGeneration) {
      setLoading(false);
    }
  }
}

function renderOverview() {
  if (!snapshot) {
    renderFailure();
    return;
  }
  const { data, root, rom, modules } = snapshot;

  const rootText = formatRootInfo(root, data);
  $("v-root").textContent = rootText;
  const romText = formatRomInfo(rom);
  $("v-rom").textContent = romText || "-";
  $("t-rom").hidden = !romText;
  $("v-kernel").textContent = data.device_kernel || "-";
  $("v-sdk").textContent = data.device_sdk || "-";
  $("v-abi").textContent = data.device_abi || "-";
  $("v-subtitle").textContent = [data.version, rootText !== "-" ? rootText : ""]
    .filter(Boolean).join(" · ") || "-";
  $("v-about-version").textContent = data.version ? `NyaZygisk ${data.version}` : "NyaZygisk";

  const monitor = normalizeStatus(data.monitor_status);
  const zygote = getAbiStatus(data, "zygote");
  const daemon = getAbiStatus(data, "daemon");
  const abiLabel = formatAbiLabel(zygote.rawAbi || daemon.rawAbi);
  $("l-zygote").textContent = abiLabel ? `${t("zygote")} (${abiLabel})` : t("zygote");
  $("l-daemon").textContent = abiLabel ? `${t("daemon")} (${abiLabel})` : t("daemon");
  renderStatus("v-monitor", monitor);
  renderStatus("v-zygote", zygote.status);
  renderStatus("v-daemon", daemon.status);
  renderHero(overallTone(monitor, zygote.status, daemon.status), monitor, data.monitor_stop_reason || "");

  renderModules(modules);
}

function renderFailure() {
  renderStatus("v-monitor", "unknown");
  renderStatus("v-zygote", "unknown");
  renderStatus("v-daemon", "unknown");
  renderHero("unknown", "unknown", "");
  $("v-subtitle").textContent = "-";
  $("v-about-version").textContent = "NyaZygisk";
  $("v-root").textContent = "-";
  $("v-rom").textContent = "-";
  $("t-rom").hidden = true;
  $("v-kernel").textContent = "-";
  $("v-sdk").textContent = "-";
  $("v-abi").textContent = "-";
  $("l-zygote").textContent = t("zygote");
  $("l-daemon").textContent = t("daemon");
  renderModules([]);
}

// ---------------------------------------------------------------------------
// Config writes

// Emits the current kernel `starttime` tick (from a fresh post-write child) and every
// running user-app process's `(app_id, starttime)` in the same monotonic clock-tick domain.
function runningProcsCommand() {
  return [
    'sh -c \'read -r _s < /proc/self/stat 2>/dev/null || exit 0; case "$_s" in *") "*) _s=${_s##*) }; set -- $_s; echo "tick=${20}";; esac\'',
    'while read -r _k _v _; do [ "$_k" = "btime" ] && { echo "btime=$_v"; break; }; done < /proc/stat 2>/dev/null',
    'stat -c "%u:%n" /proc/[0-9]* 2>/dev/null | while IFS=: read -r _u _d; do',
    '  case "$_u" in ""|*[!0-9]*) continue;; esac',
    '  _a=$((_u % 100000))',
    '  if [ "$_a" -ge 10000 ] && [ "$_a" -le 19999 ]; then',
    '    if [ -r "$_d/stat" ] && read -r _s < "$_d/stat" 2>/dev/null; then',
    '      case "$_s" in *") "*) _s=${_s##*) }; set -- $_s; echo "proc=$_a:${20}";; esac',
    '    fi',
    '  fi',
    'done',
    'true',
  ].join("\n");
}

// Writes one key of config.prop atomically, keeping every other key. Callers must pass an
// allowed key and a value made only of [A-Za-z0-9_.,].
function setConfigValue(key, value) {
  const exec = getExec();
  if (!exec || !ALLOWED_CONFIG_KEYS.has(key) || !/^[A-Za-z0-9_.,]*$/.test(value)) {
    return Promise.resolve({ code: 1 });
  }
  const withProcs = key === "exclude_apps" || key === "exclude_unmount";
  const baseCmd = [
    `umask 077 && mkdir -m 0700 -p ${CONFIG_DIR} && _tmp="${CONFIG_PATH}.tmp.$$" &&`,
    `{ if [ -f ${CONFIG_PATH} ]; then`,
    `    while IFS= read -r _line || [ -n "$_line" ]; do`,
    `      case "$_line" in ${key}=*) ;; *) printf '%s\\n' "$_line" ;; esac`,
    `    done < ${CONFIG_PATH};`,
    `  fi;`,
    `  printf '%s=%s\\n' ${shellQuoteArg(key)} ${shellQuoteArg(value)};`,
    `} > "$_tmp" &&`,
    `chmod 0600 "$_tmp" &&`,
    `(chcon u:object_r:system_file:s0 "$_tmp" 2>/dev/null || true) &&`,
    `(chown root:root "$_tmp" 2>/dev/null || true) &&`,
    `mv -f "$_tmp" ${CONFIG_PATH} || { rm -f "${CONFIG_PATH}.tmp.$$"; exit 1; }`,
  ].join(" ");
  return exec(withProcs ? `${baseCmd} && echo "---PROCS---" && {\n${runningProcsCommand()}\n}` : baseCmd);
}

// Queues a write; getValue runs when the write starts, so it always sees the latest state.
function queueConfigWrite(key, getValue) {
  const run = configWrite.then(() => setConfigValue(key, getValue()));
  configWrite = run.catch(() => {});
  return run;
}

async function saveToggle(input, key) {
  const enabled = input.checked;
  input.disabled = true;
  const result = await queueConfigWrite(key, () => (enabled ? "1" : "0"));
  input.disabled = false;

  if (result.code !== 0) {
    input.checked = !enabled;
    showToast("save_failed", true);
    return;
  }
  showToast("saved");
}

async function saveExcludeUnmountToggle(input) {
  const enabled = input.checked;
  const previous = savedExcludeUnmount;
  userApps.forEach((app) => {
    if (app.appId !== null && savedExcluded.has(app.pkg) && !isLocked(app)) {
      ensureAppBaseline(app.appId, app.pkg);
    }
  });

  input.disabled = true;
  const result = await queueConfigWrite("exclude_unmount", () => (enabled ? "1" : "0"));
  input.disabled = false;

  if (result.code !== 0) {
    input.checked = previous;
    showToast("save_failed", true);
    return;
  }

  savedExcludeUnmount = enabled;
  const procSection = String(result.stdout || "").split("---PROCS---")[1] || "";
  const writeTick = applyRunningProcsOutput(procSection);
  const affectedPkgs = [];
  userApps.forEach((app) => {
    if (app.appId !== null && excludedApps.has(app.pkg) && !isLocked(app)) {
      affectedPkgs.push(app.pkg);
      updatePendingForAppId(app.appId, true, enabled, writeTick);
    }
  });
  savePendingStorage();
  syncPendingPollTimer();
  if (affectedPkgs.length) {
    syncAppRows(affectedPkgs);
  }
  showToast("saved");
}

// ---------------------------------------------------------------------------
// App exclusion & live process restart tracking

function loadPendingStorage(currentBootId) {
  if (!currentBootId) return;
  try {
    const raw = localStorage.getItem(PENDING_STORAGE_KEY);
    if (!raw) return;
    const parsed = JSON.parse(raw);
    if (!parsed || parsed.btime !== currentBootId || !Array.isArray(parsed.entries)) {
      localStorage.removeItem(PENDING_STORAGE_KEY);
      return;
    }
    parsed.entries.forEach((entry) => {
      if (Array.isArray(entry) && entry.length === 2) {
        const appId = Number(entry[0]);
        const tick = Number(entry[1]);
        if (Number.isFinite(appId) && Number.isFinite(tick)) {
          const existing = pendingSinceTick.get(appId);
          if (existing === undefined || tick > existing) {
            pendingSinceTick.set(appId, tick);
          }
        }
      }
    });
  } catch (_) {}
}

function savePendingStorage() {
  if (!bootId) return;
  try {
    if (!pendingSinceTick.size) {
      localStorage.removeItem(PENDING_STORAGE_KEY);
      return;
    }
    const entries = [...pendingSinceTick.entries()].filter(([, tick]) => Number.isFinite(tick));
    localStorage.setItem(PENDING_STORAGE_KEY, JSON.stringify({ btime: bootId, entries }));
  } catch (_) {}
}

// Ensures we know what state a currently-running app started with before any in-session toggle.
function ensureAppBaseline(appId, samplePkg) {
  if (appId === null || !runningOldestStart.has(appId)) {
    baselineStateByAppId.delete(appId);
    return;
  }
  if (!baselineStateByAppId.has(appId) && !pendingSinceTick.has(appId)) {
    baselineStateByAppId.set(appId, {
      maxTick: runningNewestStart.get(appId),
      excluded: savedExcluded.has(samplePkg),
      unmount: savedExcludeUnmount,
    });
  }
}

function updatePendingForAppId(appId, excluded, unmount, writeTick) {
  if (appId === null || !runningOldestStart.has(appId)) {
    pendingSinceTick.delete(appId);
    baselineStateByAppId.delete(appId);
    return;
  }
  const baseline = baselineStateByAppId.get(appId);
  const newest = runningNewestStart.get(appId);
  if (
    baseline &&
    newest <= baseline.maxTick &&
    baseline.excluded === excluded &&
    (!excluded || baseline.unmount === unmount)
  ) {
    // Reverted back to the exact config the running process already started with.
    pendingSinceTick.delete(appId);
    return;
  }
  const tick = Number.isFinite(writeTick) ? writeTick : Infinity;
  if (runningOldestStart.get(appId) <= tick) {
    pendingSinceTick.set(appId, tick);
  } else {
    pendingSinceTick.delete(appId);
  }
}

// Parses output of `runningProcsCommand()`, updates running maps, and prunes apps that
// have been stopped or restarted since their config change. Returns the captured `tick`.
function applyRunningProcsOutput(text) {
  if (!text) return null;
  let capturedTick = null;
  let capturedBtime = "";
  const oldest = new Map();
  const newest = new Map();

  text.split(/\r?\n/).forEach((rawLine) => {
    const line = rawLine.trim();
    if (line.startsWith("tick=")) {
      const val = Number(line.slice(5));
      if (Number.isFinite(val)) capturedTick = val;
    } else if (line.startsWith("btime=")) {
      capturedBtime = line.slice(6).trim();
    } else if (line.startsWith("proc=")) {
      const sep = line.indexOf(":", 5);
      if (sep > 5) {
        const appId = Number(line.slice(5, sep));
        const start = Number(line.slice(sep + 1));
        if (Number.isFinite(appId) && Number.isFinite(start)) {
          const prevMin = oldest.get(appId);
          if (prevMin === undefined || start < prevMin) oldest.set(appId, start);
          const prevMax = newest.get(appId);
          if (prevMax === undefined || start > prevMax) newest.set(appId, start);
        }
      }
    }
  });

  if (capturedTick === null && !capturedBtime) {
    return null;
  }

  if (capturedBtime && capturedBtime !== bootId) {
    const firstBootLoad = !bootId;
    bootId = capturedBtime;
    if (!firstBootLoad) {
      pendingSinceTick.clear();
      baselineStateByAppId.clear();
    }
    loadPendingStorage(bootId);
  }

  runningOldestStart = oldest;
  runningNewestStart = newest;

  let changed = false;
  for (const [appId, changeTick] of [...pendingSinceTick.entries()]) {
    const minStart = runningOldestStart.get(appId);
    if (minStart === undefined || (Number.isFinite(changeTick) && minStart > changeTick)) {
      pendingSinceTick.delete(appId);
      baselineStateByAppId.delete(appId);
      changed = true;
    }
  }
  for (const [appId, base] of [...baselineStateByAppId.entries()]) {
    if (!runningOldestStart.has(appId) || runningOldestStart.get(appId) > base.maxTick) {
      baselineStateByAppId.delete(appId);
    }
  }

  if (changed) {
    savePendingStorage();
  }
  syncPendingPollTimer();
  return capturedTick;
}

async function refreshRunningProcs() {
  if (procsRefreshing) return;
  const exec = getExec();
  if (!exec) return;
  procsRefreshing = true;
  try {
    const before = new Set(pendingSinceTick.keys());
    const result = await exec(runningProcsCommand());
    if (result && result.stdout) {
      applyRunningProcsOutput(result.stdout);
      const affected = [];
      before.forEach((appId) => {
        if (!pendingSinceTick.has(appId)) {
          (appIdGroups.get(appId) || []).forEach((pkg) => affected.push(pkg));
        }
      });
      if (affected.length) {
        syncAppRows(affected);
      }
    }
  } catch (_) {
  } finally {
    procsRefreshing = false;
  }
}

function syncPendingPollTimer() {
  const shouldPoll =
    currentTab === "apps" && !document.hidden && appsState === "ready" && pendingSinceTick.size > 0;
  if (shouldPoll && !pendingPollTimer) {
    pendingPollTimer = setInterval(() => {
      refreshRunningProcs();
    }, 2500);
  } else if (!shouldPoll && pendingPollTimer) {
    clearInterval(pendingPollTimer);
    pendingPollTimer = null;
  }
}

function appsCommand(includePmList) {
  const parts = [];
  if (includePmList) {
    parts.push('pm list packages -3 2>/dev/null');
  }
  parts.push(
    'echo "---UIDS---"',
    `cut -d' ' -f1,2 ${PACKAGES_LIST_PATH} 2>/dev/null`,
    'echo "---PROCS---"',
    runningProcsCommand(),
  );
  return parts.join("\n");
}

function listUserPackagesFromBridge() {
  if (window.NeoZygiskWebUi && typeof window.NeoZygiskWebUi.listUserPackages === "function") {
    return window.NeoZygiskWebUi.listUserPackages();
  }
  return null;
}

// Uses the active WebUI manager bridge package API in bounded chunks for display names.
function loadAppLabels(packages) {
  if (window.NeoZygiskWebUi && typeof window.NeoZygiskWebUi.getPackagesInfo === "function") {
    return window.NeoZygiskWebUi.getPackagesInfo(packages, 100);
  }
  const bridge =
    window.NeoZygiskWebUi && typeof window.NeoZygiskWebUi.getBridge === "function"
      ? window.NeoZygiskWebUi.getBridge()
      : window.ksu;
  if (!bridge || typeof bridge.getPackagesInfo !== "function" || !packages.length) {
    return {};
  }
  const labels = {};
  for (let i = 0; i < packages.length; i += 100) {
    const chunk = packages.slice(i, i + 100);
    try {
      const info = JSON.parse(bridge.getPackagesInfo(JSON.stringify(chunk)));
      (Array.isArray(info) ? info : []).forEach((item) => {
        if (item && item.packageName && item.appLabel) {
          labels[item.packageName] = String(item.appLabel);
        }
      });
    } catch (_) {
      // Skip failing batch so remaining chunks still populate labels.
    }
  }
  return labels;
}

async function loadApps(generation = refreshGeneration) {
  const exec = getExec();
  if (!exec) {
    return;
  }

  const bridgePkgs = listUserPackagesFromBridge();
  const useBridgePkgs = Array.isArray(bridgePkgs) && bridgePkgs.length > 0;
  const result = await exec(appsCommand(!useBridgePkgs));
  if (generation !== refreshGeneration) {
    return;
  }
  if (result.code !== 0 && !result.stdout) {
    appsState = "failed";
    renderApps();
    showToast("apps_failed", true);
    return;
  }

  const [pmPart, restPart = ""] = result.stdout.split("---UIDS---");
  const [uidPart = "", procPart = ""] = restPart.split("---PROCS---");
  const packages = useBridgePkgs
    ? bridgePkgs
    : pmPart
      .split(/\r?\n/)
      .map((line) => line.trim().replace(/^package:/, ""))
      .filter((pkg) => PACKAGE_RE.test(pkg));

  // Mirror the daemon: packages sharing an app id are excluded together or not at all.
  appIdByPkg = new Map();
  appIdGroups = new Map();
  uidPart.split(/\r?\n/).forEach((line) => {
    const [pkg, uid] = line.trim().split(/\s+/);
    const appId = Number(uid) % 100000;
    if (!pkg || !Number.isFinite(appId)) {
      return;
    }
    appIdByPkg.set(pkg, appId);
    if (appId >= 10000 && appId <= 19999) {
      if (!appIdGroups.has(appId)) {
        appIdGroups.set(appId, []);
      }
      appIdGroups.get(appId).push(pkg);
    }
  });
  userPackages = new Set(packages);

  applyRunningProcsOutput(procPart);

  const labels = loadAppLabels(packages);
  userApps = packages.map((pkg) => ({
    pkg,
    label: labels[pkg] || "",
    appId: appIdByPkg.has(pkg) ? appIdByPkg.get(pkg) : null,
  }));
  appsState = "ready";
  syncPendingPollTimer();
  renderApps();
}

function groupOf(app) {
  const group = app.appId !== null ? appIdGroups.get(app.appId) : null;
  return group && group.length ? group : [app.pkg];
}

// An app whose UID is shared with a system package cannot be excluded: the daemon excludes
// a UID only when every package on it is listed, and system packages must never be listed.
function isLocked(app) {
  return groupOf(app).some((pkg) => !userPackages.has(pkg));
}

function excludedUserCount() {
  if (appsState !== "ready") {
    return excludedApps.size;
  }
  return userApps.filter((app) => excludedApps.has(app.pkg) && !isLocked(app)).length;
}

function isPending(pkg) {
  const appId = appIdByPkg.has(pkg) ? appIdByPkg.get(pkg) : null;
  if (appId === null || !pendingSinceTick.has(appId) || !runningOldestStart.has(appId)) {
    return false;
  }
  return runningOldestStart.get(appId) <= pendingSinceTick.get(appId);
}

function renderAppCounts() {
  const excluded = excludedUserCount();
  const badge = $("v-excluded-count");
  badge.textContent = String(excluded);
  badge.hidden = excluded === 0;
  const filterButtons = $("app-filter").querySelectorAll("button");
  filterButtons[0].textContent = `${t("filter_all")} ${appsState === "ready" ? userApps.length : ""}`.trim();
  filterButtons[1].textContent = `${t("filter_excluded")} ${excluded}`;
  filterButtons.forEach((button) => {
    button.setAttribute("aria-pressed", String(button.dataset.filter === appFilter));
  });
}

function renderApps() {
  const list = $("app-list");
  renderAppCounts();

  if (appsState !== "ready") {
    const key = appsState === "failed" ? "apps_failed" : "apps_loading";
    list.innerHTML = `<p class="empty">${escapeHtml(t(key))}</p>`;
    return;
  }

  const query = $("app-search").value.trim().toLowerCase();
  const apps = userApps
    .filter((app) => appFilter === "all" || (excludedApps.has(app.pkg) && !isLocked(app)))
    .filter((app) => !query || app.pkg.toLowerCase().includes(query) || app.label.toLowerCase().includes(query))
    .sort((a, b) => (excludedApps.has(b.pkg) - excludedApps.has(a.pkg))
      || (a.label || a.pkg).localeCompare(b.label || b.pkg));

  if (!apps.length) {
    const key = userApps.length ? "apps_no_match" : "apps_none";
    list.innerHTML = `<p class="empty">${escapeHtml(t(key))}</p>`;
    return;
  }

  list.innerHTML = apps.map((app) => {
    const title = app.label || app.pkg;
    const initial = (title.replace(/^[^A-Za-z0-9\p{L}]+/u, "").charAt(0) || "?").toUpperCase();
    const shared = groupOf(app).length - 1;
    const locked = isLocked(app);
    let note = "";
    if (locked) {
      note = t("shared_uid_system");
    } else if (shared > 0) {
      note = t("shared_uid", { n: shared });
    }
    return `
      <label class="row toggle-row app-row">
        <input type="checkbox" role="switch" data-pkg="${escapeHtml(app.pkg)}"${excludedApps.has(app.pkg) && !locked ? " checked" : ""}${locked ? " disabled" : ""}>
        <span class="avatar" aria-hidden="true">${escapeHtml(initial)}</span>
        <span class="app-text">
          <span class="app-title">
            <span class="app-label">${escapeHtml(title)}</span>
            <span class="badge badge-warn" data-pending-for="${escapeHtml(app.pkg)}"${isPending(app.pkg) ? "" : " hidden"}>${escapeHtml(t("pending_restart"))}</span>
          </span>
          ${app.label ? `<span class="app-pkg">${escapeHtml(app.pkg)}</span>` : ""}
          ${note ? `<span class="app-note">${escapeHtml(note)}</span>` : ""}
        </span>
        <span class="switch" aria-hidden="true"></span>
      </label>
    `;
  }).join("");
}

// Updates rows in place instead of re-rendering, so a toggled row does not jump away
// from under the user's finger when the list re-sorts.
function syncAppRows(packages) {
  packages.forEach((pkg) => {
    const input = $("app-list").querySelector(`input[data-pkg="${CSS.escape(pkg)}"]`);
    if (input) {
      input.checked = excludedApps.has(pkg);
    }
    const badge = $("app-list").querySelector(`[data-pending-for="${CSS.escape(pkg)}"]`);
    if (badge) {
      badge.hidden = !isPending(pkg);
    }
  });
  renderAppCounts();
}

async function toggleApp(pkg, excluded) {
  const app = userApps.find((item) => item.pkg === pkg) || {
    pkg,
    appId: appIdByPkg.has(pkg) ? appIdByPkg.get(pkg) : null,
  };
  if (isLocked(app)) {
    return;
  }
  ensureAppBaseline(app.appId, pkg);

  const group = groupOf(app);
  group.forEach((member) => {
    if (excluded) {
      excludedApps.add(member);
    } else {
      excludedApps.delete(member);
    }
  });
  updatePendingForAppId(app.appId, excluded, savedExcludeUnmount, Infinity);
  syncAppRows(group);

  // Drop packages that are no longer installed so the list never holds invisible entries.
  let written = "";
  const result = await queueConfigWrite("exclude_apps", () => {
    written = [...excludedApps]
      .filter((p) => userPackages.has(p) && PACKAGE_RE.test(p))
      .sort()
      .join(",");
    return written;
  });

  if (result.code !== 0) {
    excludedApps = new Set(savedExcluded);
    updatePendingForAppId(app.appId, savedExcluded.has(pkg), savedExcludeUnmount, null);
    renderApps();
    showToast("save_failed", true);
    return;
  }
  savedExcluded = new Set(written ? written.split(",") : []);
  const procSection = String(result.stdout || "").split("---PROCS---")[1] || "";
  const writeTick = applyRunningProcsOutput(procSection);
  updatePendingForAppId(app.appId, savedExcluded.has(pkg), savedExcludeUnmount, writeTick);
  savePendingStorage();
  syncPendingPollTimer();
  syncAppRows(group);
  showToast("saved");
}
