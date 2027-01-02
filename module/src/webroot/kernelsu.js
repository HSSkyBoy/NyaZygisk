let callbackCounter = 0;

function getUniqueCallbackName(prefix) {
  return `${prefix}_callback_${Date.now()}_${callbackCounter++}`;
}

function getBridge() {
  return (
    window.ksu ||
    window.kernelsu ||
    window.KernelSU ||
    window.WebUIX ||
    window.apatch ||
    window.mmrl ||
    null
  );
}

function normalizeResult(result) {
  if (typeof result === "string") {
    return { code: 0, errno: 0, stdout: result, stderr: "" };
  }

  if (!result) {
    return { code: 1, errno: 1, stdout: "", stderr: "Empty bridge result" };
  }

  return {
    code: firstDefined(result.code, result.errno, 0),
    errno: firstDefined(result.errno, result.code, 0),
    stdout: firstDefined(result.stdout, result.output, ""),
    stderr: firstDefined(result.stderr, result.error, ""),
  };
}

function firstDefined() {
  for (let i = 0; i < arguments.length; i += 1) {
    if (arguments[i] !== undefined && arguments[i] !== null) {
      return arguments[i];
    }
  }
  return undefined;
}

function normalizeCallbackResult(errno, stdout, stderr) {
  return normalizeResult({
    errno,
    code: errno,
    stdout,
    stderr,
  });
}

const EXEC_TIMEOUT_MS = 30000;
const DEFAULT_EXEC_PATH = [
  "/system/bin",
  "/system/xbin",
  "/vendor/bin",
  "/data/adb/ksu/bin",
  "/data/adb/ap/bin",
  "/data/adb/modules/zygisksu/bin",
].join(":");
const PACKAGE_NAME_RE = /^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)+$/;

function shellQuote(value) {
  return `'${String(value).replace(/'/g, "'\\''")}'`;
}

function buildExecOptions(options = {}) {
  const { timeoutMs, env, ...rest } = options || {};
  const mergedPath = env && env.PATH ? `${env.PATH}:${DEFAULT_EXEC_PATH}` : DEFAULT_EXEC_PATH;
  const execOptions = { ...rest };
  if (env && typeof env === "object") {
    const cleanEnv = { ...env };
    if (!Object.prototype.hasOwnProperty.call(cleanEnv, "PATH") || cleanEnv.PATH === undefined) {
      delete cleanEnv.PATH;
    }
    if (Object.keys(cleanEnv).length > 0) {
      execOptions.env = cleanEnv;
    }
  }
  return {
    timeoutMs: Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : EXEC_TIMEOUT_MS,
    mergedPath,
    execOptions,
  };
}

function prependPathExport(command, pathValue) {
  return `PATH=${shellQuote(pathValue)}\${PATH:+:\$PATH}; export PATH\n${command}`;
}

async function callExec(bridge, command, options = {}) {
  if (typeof bridge.exec !== "function") {
    throw new Error("Bridge does not provide exec()");
  }

  const { timeoutMs, mergedPath, execOptions } = buildExecOptions(options);
  const wrappedCommand = prependPathExport(command, mergedPath);
  const isOneArg = bridge.exec.length === 1;

  return new Promise((resolve, reject) => {
    const callbackName = getUniqueCallbackName("exec");
    let settled = false;
    let timeoutId = null;

    const cleanup = () => {
      if (timeoutId !== null) {
        clearTimeout(timeoutId);
        timeoutId = null;
      }
      delete window[callbackName];
    };

    const settle = (callback) => {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      callback();
    };

    const handleDirectReturn = (value, allowNullAsync) => {
      if (value && typeof value.then === "function") {
        value.then(
          (resolved) => settle(() => resolve(normalizeResult(resolved))),
          (error) => settle(() => reject(error)),
        );
        return true;
      }
      if (value === undefined || (allowNullAsync && value === null)) {
        return false;
      }
      settle(() => resolve(normalizeResult(value)));
      return true;
    };

    window[callbackName] = (errno, stdout, stderr) => {
      settle(() => resolve(normalizeCallbackResult(errno, stdout, stderr)));
    };

    timeoutId = setTimeout(() => {
      settle(() => reject(new Error(`Bridge exec timed out after ${timeoutMs}ms`)));
    }, timeoutMs);

    try {
      // Sync / 1-arg bridges accept only `(command)`; KernelSU / APatch / WebUIX
      // callback bridges accept `(command, optionsJson, callbackName)`.
      const result = isOneArg
        ? bridge.exec(wrappedCommand)
        : bridge.exec(wrappedCommand, JSON.stringify(execOptions), callbackName);
      if (handleDirectReturn(result, !isOneArg)) {
        return;
      }
      // Async callback bridge: wait for `window[callbackName]` up to `timeoutMs`
      // without ever re-executing the command.
    } catch (error) {
      if (isOneArg) {
        settle(() => reject(error));
        return;
      }
      // Fall back to 1-arg invocation only when the 3-arg call itself threw synchronously.
      try {
        const fallbackResult = bridge.exec(wrappedCommand);
        if (!handleDirectReturn(fallbackResult, false)) {
          settle(() => reject(error));
        }
      } catch (fallbackError) {
        settle(() => reject(fallbackError));
      }
    }
  });
}

function listUserPackages() {
  const bridge = getBridge();
  if (!bridge || typeof bridge.listPackages !== "function") {
    return null;
  }
  try {
    const raw = bridge.listPackages("user");
    const parsed = typeof raw === "string" ? JSON.parse(raw) : raw;
    if (!Array.isArray(parsed)) {
      return null;
    }
    const packages = parsed
      .map((item) => String(item || "").trim())
      .filter((pkg) => PACKAGE_NAME_RE.test(pkg));
    return packages.length ? packages : null;
  } catch (_) {
    return null;
  }
}

function getPackagesInfo(packages, chunkSize = 100) {
  const bridge = getBridge();
  if (!bridge || typeof bridge.getPackagesInfo !== "function" || !Array.isArray(packages) || !packages.length) {
    return {};
  }
  const size = Math.max(1, Math.floor(Number(chunkSize) || 100));
  const labels = {};
  for (let i = 0; i < packages.length; i += size) {
    const chunk = packages.slice(i, i + size);
    try {
      const raw = bridge.getPackagesInfo(JSON.stringify(chunk));
      const info = typeof raw === "string" ? JSON.parse(raw) : raw;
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

async function exec(command, options = {}) {
  const bridge = getBridge();
  if (!bridge) {
    return {
      code: 127,
      errno: 127,
      stdout: "",
      stderr: "No supported WebUI bridge detected",
    };
  }

  try {
    return await callExec(bridge, command, options);
  } catch (error) {
    return {
      code: 1,
      errno: 1,
      stdout: "",
      stderr: error instanceof Error ? error.message : String(error),
    };
  }
}

window.NeoZygiskWebUi = {
  exec,
  getBridge,
  shellQuote,
  listUserPackages,
  getPackagesInfo,
  DEFAULT_EXEC_PATH,
};
