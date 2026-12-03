"use strict";

// Running programs, read-only. Linux reads /proc directly; macOS uses ps; Windows asks PowerShell for
// the executable path. A program is flagged only for facts that can be shown: it runs from a folder
// that ordinary downloads or temp files land in, its file is gone from disk, or it is a file a scan
// already flagged. Nothing is flagged for its name alone.

const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");

const { runReadOnly } = require("../networkAudit");

const MAX_PROCESSES = 4000;

function parsePsOutput(text) {
  const list = [];

  for (const line of String(text || "").split("\n")) {
    const match = line.match(/^\s*(\d+)\s+(.+?)\s*$/);
    if (match) list.push({ pid: Number(match[1]), exe: match[2], name: path.basename(match[2]) });
  }

  return list;
}

function parseWindowsOutput(text) {
  const list = [];

  for (const line of String(text || "").split(/\r?\n/)) {
    const [pid, exe] = line.split("\t");
    if (/^\d+$/.test(pid || "") && exe) list.push({ pid: Number(pid), exe: exe.trim(), name: path.win32.basename(exe.trim()) });
  }

  return list;
}

async function collectProcesses({ runner = runReadOnly, platform = process.platform, procDir = "/proc" } = {}) {
  const readAt = new Date().toISOString();

  try {
    if (platform === "linux") {
      const entries = await fs.readdir(procDir);
      const list = [];

      for (const entry of entries) {
        if (!/^\d+$/.test(entry) || list.length >= MAX_PROCESSES) continue;

        try {
          const exe = await fs.readlink(path.join(procDir, entry, "exe"));
          list.push({ pid: Number(entry), exe: exe.replace(/ \(deleted\)$/, ""), name: path.basename(exe), deleted: / \(deleted\)$/.test(exe) });
        } catch {
          /* kernel threads and other users' processes have no readable exe */
        }
      }

      return { supported: true, readAt, error: null, processes: list };
    }

    if (platform === "darwin") {
      const result = await runner("ps", ["-axo", "pid=,comm="]);
      if (!result.ok) throw new Error(result.message || "ps did not run.");
      return { supported: true, readAt, error: null, processes: parsePsOutput(result.stdout).slice(0, MAX_PROCESSES) };
    }

    if (platform === "win32") {
      const result = await runner("powershell", [
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath } | ForEach-Object { \"$($_.ProcessId)`t$($_.ExecutablePath)\" }"
      ]);
      if (!result.ok) throw new Error(result.message || "PowerShell did not run.");
      return { supported: true, readAt, error: null, processes: parseWindowsOutput(result.stdout).slice(0, MAX_PROCESSES) };
    }

    return { supported: false, readAt, error: `Process listing is not available on ${platform}.`, processes: [] };
  } catch (error) {
    return { supported: false, readAt, error: error.message, processes: [] };
  }
}

function lower(value, platform) {
  return platform === "win32" ? String(value).toLowerCase() : String(value);
}

function inside(candidate, folder, platform) {
  const a = lower(candidate, platform);
  const b = lower(folder, platform);
  const rel = (platform === "win32" ? path.win32 : path.posix).relative(b, a);
  return rel !== "" && !rel.startsWith("..") && !(platform === "win32" ? path.win32 : path.posix).isAbsolute(rel);
}

// Folders where a normal installed program does not live.
function untrustedFolders({ platform = process.platform, home = os.homedir(), tmp = os.tmpdir(), env = process.env } = {}) {
  const folders = [path.join(home, "Downloads"), tmp];

  if (platform === "win32") {
    folders.push(path.join(env.LOCALAPPDATA || path.join(home, "AppData", "Local"), "Temp"));
  } else {
    folders.push("/tmp", "/var/tmp", "/dev/shm");
  }

  return [...new Set(folders)];
}

// `threatPaths` are files a scan already flagged. Returns structured findings.
function auditProcesses(snapshot, { threatPaths = [], platform = process.platform, folders = untrustedFolders({ platform }), selfPid = process.pid } = {}) {
  const findings = [];
  const flagged = new Set(threatPaths.map(item => lower(item, platform)));

  for (const proc of snapshot.processes || []) {
    if (proc.pid === selfPid || proc.pid <= 1) continue;

    const key = lower(proc.exe, platform);
    let reason = null;
    let severity = "medium";
    let evidence = null;

    if (flagged.has(key)) {
      reason = "This running program is a file that a scan flagged as a threat.";
      severity = "high";
      evidence = `Executable ${proc.exe} matches a flagged file.`;
    } else if (proc.deleted) {
      reason = "This program is running from a file that has been deleted from disk.";
      evidence = `Executable ${proc.exe} no longer exists.`;
    } else {
      const folder = folders.find(item => inside(proc.exe, item, platform));

      if (folder) {
        reason = "This program runs from a downloads or temporary folder, where installed software does not normally live.";
        evidence = `Executable ${proc.exe} is inside ${folder}.`;
      }
    }

    if (!reason) continue;

    findings.push({
      category: "process",
      pid: proc.pid,
      exe: proc.exe,
      name: proc.name,
      severity,
      reason,
      evidence
    });
  }

  return findings;
}

module.exports = { collectProcesses, auditProcesses, parsePsOutput, parseWindowsOutput, untrustedFolders };
