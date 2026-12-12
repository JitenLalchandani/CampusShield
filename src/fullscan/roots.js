"use strict";

const os = require("node:os");
const path = require("node:path");

const { isProtectedPath } = require("../scanner/engine");

const MAX_CUSTOM_ROOTS = 10;

function isInside(candidate, parent) {
  const relative = path.relative(parent, candidate);
  return relative === "" || (!relative.startsWith("..") && !path.isAbsolute(relative));
}

function startupFolders(platform, home, env) {
  if (platform === "darwin") {
    return [path.join(home, "Library", "LaunchAgents"), "/Library/LaunchAgents", "/Library/LaunchDaemons"];
  }

  if (platform === "win32") {
    const appData = env.APPDATA || path.join(home, "AppData", "Roaming");
    const programData = env.ProgramData || "C:\\ProgramData";

    return [
      path.join(appData, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"),
      path.join(programData, "Microsoft", "Windows", "Start Menu", "Programs", "StartUp")
    ];
  }

  return [path.join(home, ".config", "autostart"), "/etc/xdg/autostart"];
}

function applicationFolders(platform, env) {
  if (platform === "darwin") return ["/Applications"];

  if (platform === "win32") {
    return [env.ProgramFiles || "C:\\Program Files", env["ProgramFiles(x86)"] || "C:\\Program Files (x86)"];
  }

  return ["/opt", "/usr/local/bin"];
}

const SYSTEM_TEMP = ["/tmp", "/var/tmp"];

// `systemTemp` is the shared, system-wide temp folders. Production always uses the defaults; tests pass [] so a
// scan only reads their own sandbox and never another process's files in the real /tmp.
function tempFolders(platform, tmp, systemTemp = SYSTEM_TEMP) {
  return platform === "win32" ? [tmp] : [...new Set([tmp, ...systemTemp])];
}

// Drops duplicates and folders that sit inside another root, so no file is read twice.
function collapse(paths) {
  const unique = [...new Set(paths.filter(Boolean).map(item => path.resolve(item)))];
  return unique.filter(item => !unique.some(other => other !== item && isInside(item, other)));
}

// Validates folders the caller asked to include. Only absolute paths are accepted.
function cleanCustomRoots(customRoots) {
  if (customRoots === undefined || customRoots === null) return [];

  if (!Array.isArray(customRoots)) {
    throw Object.assign(new Error("customRoots must be a list of folder paths."), { statusCode: 400 });
  }

  if (customRoots.length > MAX_CUSTOM_ROOTS) {
    throw Object.assign(new Error(`Choose at most ${MAX_CUSTOM_ROOTS} extra folders.`), { statusCode: 400 });
  }

  return customRoots.map(item => {
    const value = typeof item === "string" ? item.trim() : "";

    if (!value || value.includes("\0") || !path.isAbsolute(value)) {
      throw Object.assign(new Error("Each extra folder must be an absolute path."), { statusCode: 400 });
    }

    return path.resolve(value);
  });
}

// Which folders a scan covers. Quick looks where new downloads and autostart items land. Full adds the
// home folder, installed applications and connected external drives.
function scanRootsFor({
  mode = "quick",
  platform = process.platform,
  home = os.homedir(),
  tmp = os.tmpdir(),
  env = process.env,
  drives = [],
  customRoots = [],
  systemTemp = SYSTEM_TEMP
} = {}) {
  if (mode !== "quick" && mode !== "full") {
    throw Object.assign(new Error("mode must be quick or full."), { statusCode: 400 });
  }

  const startup = startupFolders(platform, home, env);
  const base =
    mode === "quick"
      ? [path.join(home, "Downloads"), path.join(home, "Desktop"), ...tempFolders(platform, tmp, systemTemp), ...startup]
      : [home, ...applicationFolders(platform, env), ...drives, ...startup, ...tempFolders(platform, tmp, systemTemp)];

  const roots = collapse([...base, ...cleanCustomRoots(customRoots)]);
  const protectedRoots = roots.filter(item => isProtectedPath(item, platform));

  return {
    roots: roots.filter(item => !protectedRoots.includes(item)),
    startup,
    protectedRoots
  };
}

module.exports = { scanRootsFor, cleanCustomRoots, collapse, startupFolders, MAX_CUSTOM_ROOTS };
