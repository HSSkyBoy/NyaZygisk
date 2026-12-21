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

async function callExec(bridge, command, options = {}) {
  if (typeof bridge.exec !== "function") {
    throw new Error("Bridge does not provide exec()");
  }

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

    const handleDirectReturn = (value) => {
      if (value && typeof value.then === "function") {
        value.then(
          (resolved) => settle(() => resolve(normalizeResult(resolved))),
          (error) => settle(() => reject(error)),
        );
        return true;
      }
      if (value !== undefined) {
        settle(() => resolve(normalizeResult(value)));
        return true;
      }
      return false;
    };

    window[callbackName] = (errno, stdout, stderr) => {
      settle(() => resolve(normalizeCallbackResult(errno, stdout, stderr)));
    };

    timeoutId = setTimeout(() => {
      settle(() => reject(new Error(`Bridge exec timed out after ${EXEC_TIMEOUT_MS}ms`)));
    }, EXEC_TIMEOUT_MS);

    try {
      // Sync / 1-arg bridges accept only `(command)`; KernelSU / APatch / WebUIX
      // callback bridges accept `(command, optionsJson, callbackName)`.
      const result =
        bridge.exec.length === 1
          ? bridge.exec(command)
          : bridge.exec(command, JSON.stringify(options), callbackName);
      if (handleDirectReturn(result)) {
        return;
      }
      // Async callback bridge: wait for `window[callbackName]` up to `EXEC_TIMEOUT_MS`
      // without ever re-executing the command.
    } catch (error) {
      if (bridge.exec.length === 1) {
        settle(() => reject(error));
        return;
      }
      // Fall back to 1-arg invocation only when the 3-arg call itself threw synchronously.
      try {
        const fallbackResult = bridge.exec(command);
        if (!handleDirectReturn(fallbackResult)) {
          settle(() => reject(error));
        }
      } catch (fallbackError) {
        settle(() => reject(fallbackError));
      }
    }
  });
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
};
