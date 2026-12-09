"use strict";

// Full-device scan orchestrator and consent-based remediation.
//
// A scan reads files (through the existing scanner), running programs, network connections and OS
// settings, and produces findings. It never changes anything. Changes happen only through
// remediate(), which needs an explicit confirmation and writes every action to the audit chain.

const crypto = require("node:crypto");
const { createReadStream } = require("node:fs");
const fs = require("node:fs/promises");
const path = require("node:path");

const { capabilitiesFor, isDesktop, normalizeDeviceType, typeForPlatform } = require("../device/profile");
const { analyze } = require("../network/detect");
const { collectNetworkPosture } = require("../networkAudit");
const { listRemovableDrives } = require("../usb/drives");
const { createAuditChain } = require("./auditChain");
const { mobileFindings } = require("./mobile");
const { validateMobileScan } = require("./mobileScan");
const { auditProcesses, collectProcesses } = require("./processes");
const { runPosture } = require("./posture");
const { scanRootsFor } = require("./roots");

const POLL_MS = 150;
const SEVERITY_PENALTY = { critical: 40, high: 20, medium: 8, low: 3, info: 0 };
const FILE_ACTIONS = ["quarantine", "delete", "dismiss"];

function httpError(message, statusCode = 400, code = null) {
  return Object.assign(new Error(message), { statusCode, code });
}

function reasonText(reasons) {
  const list = Array.isArray(reasons) ? reasons : reasons ? [reasons] : [];
  return list.map(item => (typeof item === "string" ? item : item.detail || item.reason || item.message || item.rule || "")).filter(Boolean);
}

function hashFile(file) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash("sha256");
    const stream = createReadStream(file);
    stream.on("error", reject);
    stream.on("data", chunk => hash.update(chunk));
    stream.on("end", () => resolve(hash.digest("hex")));
  });
}

// Before a file is moved or deleted, check it is still the file the scan flagged. After a restart, or
// a long wait, it may be gone or replaced, and acting on it would hit the wrong thing.
async function verifyFile(finding) {
  let stat;

  try {
    stat = await fs.lstat(finding.targetPath);
  } catch (error) {
    if (error.code === "ENOENT") return { ok: false, code: "missing", message: "The file is no longer on disk. Rescan to refresh the list." };
    return { ok: false, code: "unreadable", message: `The file could not be checked: ${error.message}` };
  }

  if (!stat.isFile() || stat.isSymbolicLink()) return { ok: false, code: "changed", message: "The path is no longer a regular file. Rescan before cleaning." };
  if (!finding.sha256) return { ok: true };

  try {
    if ((await hashFile(finding.targetPath)) !== finding.sha256) {
      return { ok: false, code: "changed", message: "The file changed since the scan, so it was left alone. Rescan before cleaning." };
    }
  } catch (error) {
    return { ok: false, code: "unreadable", message: `The file could not be read to verify it: ${error.message}` };
  }

  return { ok: true };
}

function pathKey(value, platform = process.platform) {
  return platform === "win32" ? String(value).toLowerCase() : String(value);
}

function summarize(findings, notChecked, postureScore) {
  const open = findings.filter(item => !item.dismissed && item.category !== "guided");
  const penalty = open.reduce((sum, item) => sum + (SEVERITY_PENALTY[item.severity] || 0), 0);
  const score = Math.max(0, Math.min(100, (postureScore ?? 100) - penalty));
  const severe = open.some(item => item.severity === "critical" || (item.severity === "high" && (item.category === "file" || item.category === "process")));
  const risky = open.some(item => ["high", "medium"].includes(item.severity));

  return { score, overallStatus: severe ? "critical" : risky ? "at_risk" : "safe", openCount: open.length, notCheckedCount: notChecked.length };
}

function createFullScanService({
  scanner,
  dataDir,
  audit = async () => {},
  network = null,
  collectNetwork = collectNetworkPosture,
  processes = collectProcesses,
  posture = runPosture,
  drives = listRemovableDrives,
  platform = process.platform,
  killProcess = (pid, signal) => process.kill(pid, signal),
  // Overrides for where "home" and "temp" are, so a test can point a scan at a sandbox.
  scanEnv = {},
  store = null,
  auditChain = createAuditChain(dataDir)
}) {
  let job = { id: null, status: "idle", mode: null, deviceType: null, scannedCount: 0, currentPath: null, findingsCount: 0, phase: null, startedAt: null, finishedAt: null, error: null };
  let result = null;
  let running = null;
  let cancelRequested = false;

  const hostType = typeForPlatform(platform);
  const listeners = new Set();
  let loaded = false;

  // Pushes the current progress to everyone watching (server-sent events).
  function emit() {
    const snapshot = { ...job };
    for (const listener of listeners) {
      try { listener(snapshot); } catch { listeners.delete(listener); }
    }
  }

  function subscribe(listener) {
    listeners.add(listener);
    return () => listeners.delete(listener);
  }

  async function persist(record) {
    if (!store?.fullScans) return;
    await store.fullScans.upsert(record).catch(error => console.error("Could not save the device scan:", error.message));
  }

  // After a restart the latest saved result becomes the current one, so findings can still be handled.
  async function loadLatest() {
    if (loaded || result || !store?.fullScans) return;
    loaded = true;
    // A phone's own audit is saved here too, but it is not a scan of this computer.
    const saved = await store.fullScans.all(50).catch(() => []);
    const latest = saved.find(record => record.mode !== "mobile_audit");
    if (latest) result = latest;
  }

  async function ownerOf(id) {
    await loadLatest();
    if (result?.findings.some(item => item.id === id)) return result;
    if (!store?.fullScans) return null;
    const saved = await store.fullScans.all(50).catch(() => []);
    return saved.find(record => record.findings.some(item => item.id === id)) || null;
  }

  function refreshVerdict(record) {
    const open = record.findings.filter(item => !item.resolved);
    const verdict = summarize(open, record.notChecked, record.postureScore ?? null);
    record.openCount = verdict.openCount;

    if (isDesktop(record.deviceType)) {
      // A scan that was stopped early never says "safe": part of the device was not checked.
      const stopped = record.cancelled === true && verdict.overallStatus === "safe";
      record.overallStatus = stopped ? "unverified" : verdict.overallStatus;
      record.score = stopped ? null : verdict.score;
    }

    return verdict;
  }

  function progress() {
    return { ...job };
  }

  function requireDevice(deviceType) {
    const type = normalizeDeviceType(deviceType) || hostType;

    if (!type) throw httpError("Choose a device type first.", 400);
    if (isDesktop(type) && type !== hostType) {
      throw httpError(
        `This computer runs ${hostType || platform}, so it cannot scan a ${type} device. Switch the device type or run CampusShield on that computer.`,
        409,
        "device_mismatch"
      );
    }

    return type;
  }

  async function pollScan(scanId) {
    for (;;) {
      const scan = await scanner.getScan(scanId);

      if (scan) {
        job.scannedCount = scan.filesScanned || 0;
        job.currentPath = scan.currentDirectory || job.currentPath;
        job.findingsCount = scan.threatCount || 0;
        emit();
        if (scan.status !== "running") return scan;
      }

      if (cancelRequested) {
        try { scanner.cancelScan(scanId); } catch { /* already finished */ }
      }

      await new Promise(resolve => setTimeout(resolve, POLL_MS));
    }
  }

  async function runDesktop({ mode, deviceType, customRoots }) {
    let removable = [];
    const notChecked = [];

    if (mode === "full") {
      const found = await drives().catch(error => ({ ok: false, drives: [], reason: error.message }));
      removable = (found.drives || []).map(item => item.mountPoint).filter(Boolean);
      if (!found.ok) notChecked.push({ id: "external-drives", title: "External and USB drives", reason: found.reason || "Drives could not be listed." });
    }

    const plan = scanRootsFor({ mode, platform, drives: removable, customRoots, ...scanEnv });

    job.phase = "files";
    emit();
    const started = await scanner.startScan({ scope: "custom", targets: plan.roots, trigger: "fullscan" });
    const scan = await pollScan(started.id);
    const threats = (scan.threats || []).filter(item => item.status === "detected");
    const findings = [];

    for (const threat of threats) {
      findings.push({
        category: "file",
        scanId: scan.id,
        threatId: threat.id,
        targetPath: threat.filePath,
        sha256: threat.sha256 || null,
        severity: threat.severity || "medium",
        title: threat.name,
        reason: reasonText(threat.reasons)[0] || "This file matched a detection rule.",
        evidence: reasonText(threat.reasons).join("; ") || "Matched a signature or heuristic rule.",
        allowedActions: [...FILE_ACTIONS]
      });
    }

    if (cancelRequested) {
      notChecked.push({ id: "cancelled", title: "Running programs, network and security settings", reason: "The scan was stopped before these were checked." });

      return {
        findings,
        notChecked,
        postureScore: null,
        coverage: {
          roots: plan.roots,
          filesScanned: scan.filesScanned || 0,
          permissionSkipped: scan.permissionSkipped || 0,
          protectedSkipped: scan.protectedSkipped || 0,
          truncated: true,
          stopReason: "cancelled",
          errors: (scan.errors || []).slice(0, 10)
        }
      };
    }

    job.phase = "processes";
    emit();
    const snapshot = await processes();
    let processFindings = [];

    if (snapshot.supported) {
      processFindings = auditProcesses(snapshot, { threatPaths: threats.map(item => item.filePath), platform });
    } else {
      notChecked.push({ id: "processes", title: "Running programs", reason: snapshot.error || "Could not be listed." });
    }

    for (const item of processFindings) {
      findings.push({ ...item, allowedActions: ["kill_process", "dismiss"] });
      const file = findings.find(other => other.category === "file" && pathKey(other.targetPath, platform) === pathKey(item.exe, platform));
      if (file) (file.runningPids ||= []).push(item.pid);
    }

    job.phase = "network";
    emit();

    try {
      const netSettings = network ? (await network.status()).settings : { ignoredProcesses: [], outbound: true };
      const posturedNetwork = await collectNetwork();

      for (const item of analyze(posturedNetwork, netSettings)) {
        findings.push({
          category: "network",
          fingerprint: item.fingerprint,
          severity: item.severity,
          title: item.title,
          reason: item.why || item.detail,
          evidence: item.detail,
          process: item.process,
          allowedActions: ["dismiss"]
        });
      }

      if (!posturedNetwork.connections?.supported) {
        notChecked.push({ id: "connections", title: "Outbound connections", reason: posturedNetwork.connections?.error || "Could not be read." });
      }
    } catch (error) {
      notChecked.push({ id: "network", title: "Network audit", reason: error.message });
    }

    job.phase = "posture";
    emit();
    const checked = await posture({ deviceType });

    for (const item of checked.findings) {
      findings.push({ ...item, allowedActions: ["dismiss"] });
    }

    notChecked.push(...checked.notChecked);

    return {
      findings,
      notChecked,
      postureScore: checked.score,
      coverage: {
        roots: plan.roots,
        filesScanned: scan.filesScanned || 0,
        permissionSkipped: scan.permissionSkipped || 0,
        protectedSkipped: scan.protectedSkipped || 0,
        truncated: Boolean(scan.truncated),
        stopReason: scan.stopReason || null,
        errors: (scan.errors || []).slice(0, 10)
      }
    };
  }

  function runMobile(deviceType) {
    return {
      findings: mobileFindings(deviceType),
      notChecked: [{ id: "device", title: "The phone itself", reason: "CampusShield runs on a computer and cannot read a phone. Follow the guided checks on the phone." }],
      postureScore: null,
      coverage: { roots: [], filesScanned: 0, permissionSkipped: 0, protectedSkipped: 0, truncated: false, stopReason: null, errors: [] }
    };
  }

  async function runFullDeviceScan({ mode = "quick", deviceType, customRoots } = {}) {
    if (mode !== "quick" && mode !== "full") throw httpError("mode must be quick or full.", 400);

    const type = requireDevice(deviceType);

    if (running) throw httpError("A device scan is already running.", 409);

    cancelRequested = false;
    job = {
      id: crypto.randomUUID(),
      status: "scanning",
      mode,
      deviceType: type,
      scannedCount: 0,
      currentPath: null,
      findingsCount: 0,
      phase: "starting",
      startedAt: new Date().toISOString(),
      finishedAt: null,
      error: null
    };

    const current = job;
    emit();
    const work = (async () => {
      try {
        const raw = isDesktop(type) ? await runDesktop({ mode, deviceType: type, customRoots }) : runMobile(type);
        const findings = raw.findings.map((item, index) => ({ id: `${current.id.slice(0, 8)}-${index + 1}`, dismissed: false, ...item }));
        const verdict = summarize(findings, raw.notChecked, raw.postureScore);

        result = {
          id: current.id,
          scanId: current.id,
          mode,
          deviceType: type,
          startedAt: current.startedAt,
          finishedAt: new Date().toISOString(),
          // Phones are never "safe": nothing on them was read.
          overallStatus: isDesktop(type) && !(cancelRequested && verdict.overallStatus === "safe") ? verdict.overallStatus : "unverified",
          score: isDesktop(type) && !(cancelRequested && verdict.overallStatus === "safe") ? verdict.score : null,
          openCount: verdict.openCount,
          findings,
          notChecked: raw.notChecked,
          coverage: raw.coverage,
          cancelled: cancelRequested
        };

        await persist(result);
        job = { ...job, status: cancelRequested ? "cancelled" : "complete", phase: "done", findingsCount: verdict.openCount, finishedAt: result.finishedAt };
        emit();
        await audit({ kind: "scan", message: `Full device scan (${mode}, ${type}): ${verdict.openCount} finding${verdict.openCount === 1 ? "" : "s"}, status ${result.overallStatus}`, severity: verdict.openCount ? "MEDIUM" : null });
        return result;
      } catch (error) {
        job = { ...job, status: "failed", phase: "done", error: error.message, finishedAt: new Date().toISOString() };
        emit();
        throw error;
      } finally {
        running = null;
      }
    })();

    running = work;
    work.catch(() => {});
    return work;
  }

  // Starts a scan and returns right away with the first progress snapshot.
  function start(options = {}) {
    const promise = runFullDeviceScan(options);
    promise.catch(error => console.error("Full device scan failed:", error.message));
    return progress();
  }

  function cancel() {
    if (!running) throw httpError("No device scan is running.", 409);
    cancelRequested = true;
    job = { ...job, phase: "stopping" };
    emit();
    return { cancelled: true };
  }

  async function status(deviceType) {
    await loadLatest();
    const type = normalizeDeviceType(deviceType) || hostType;

    return {
      deviceType: type,
      hostType,
      capabilities: capabilitiesFor(type),
      mismatch: Boolean(type && isDesktop(type) && type !== hostType),
      progress: progress(),
      hasResult: Boolean(result)
    };
  }

  // Saved scans without their findings, newest first, at most 50.
  async function history(limit = 50) {
    await loadLatest();
    const max = Math.min(Math.max(Number(limit) || 50, 1), 50);
    const saved = store?.fullScans ? await store.fullScans.all(max).catch(() => []) : result ? [result] : [];

    return saved.map(({ findings, ...rest }) => ({ ...rest, findingsCount: findings.length }));
  }

  // A scan a phone ran on itself. The server checks it, gives it its own id, and keeps it in the same
  // 50-scan history. Nothing in it can be used to change this computer.
  const mobileAttempts = new Map();

  async function submitMobile(body, { callerKey = "anonymous", callerLabel = "" } = {}) {
    const cutoff = Date.now() - 10 * 60 * 1000;
    const recent = (mobileAttempts.get(callerKey) || []).filter(time => time > cutoff);

    if (recent.length >= 10) {
      mobileAttempts.set(callerKey, recent);
      throw httpError("Too many phone scans in ten minutes. Wait a while and try again.", 429);
    }

    const valid = validateMobileScan(body);

    if (!store?.fullScans) throw httpError("Scan history is not available on this server.", 503);

    if (valid.clientScanId) {
      const existing = (await store.fullScans.all(50)).find(record => record.clientScanId === valid.clientScanId && record.deviceType === valid.deviceType);
      if (existing) return { duplicate: true, scan: existing };
    }

    recent.push(Date.now());
    mobileAttempts.set(callerKey, recent);

    const id = crypto.randomUUID();
    const findings = valid.findings.map((item, index) => ({
      id: `${id.slice(0, 8)}-${index + 1}`,
      ...item,
      targetPath: null,
      pid: null,
      exe: null,
      sha256: null,
      runningPids: [],
      allowedActions: [],
      dismissed: false,
      resolved: null
    }));

    const record = {
      id,
      scanId: id,
      clientScanId: valid.clientScanId,
      mode: valid.mode,
      deviceType: valid.deviceType,
      startedAt: valid.startedAt,
      finishedAt: valid.finishedAt,
      overallStatus: valid.overallStatus,
      score: valid.score,
      openCount: findings.length,
      findings,
      notChecked: valid.notChecked,
      coverage: valid.coverage,
      cancelled: false
    };

    const saved = await store.fullScans.upsert(record);
    await audit({
      kind: "scan",
      message: `Phone audit saved (${valid.deviceType}): ${findings.length} finding${findings.length === 1 ? "" : "s"}, status ${valid.overallStatus}${callerLabel ? ` (${callerLabel})` : ""}`,
      severity: findings.length ? "LOW" : null
    });

    return { duplicate: false, scan: saved };
  }

  async function resultById(id) {
    await loadLatest();
    if (!id || result?.scanId === id) return result;
    return store?.fullScans ? store.fullScans.get(id).catch(() => null) : null;
  }

  async function lastResult() {
    await loadLatest();
    return result;
  }

  async function currentProcesses() {
    const snapshot = await processes();
    return snapshot.supported ? snapshot.processes : [];
  }

  async function terminate(finding, list) {
    const live = list.find(item => item.pid === finding.pid && pathKey(item.exe, platform) === pathKey(finding.exe, platform));

    if (!live) return { ok: false, code: "gone", message: "That program is no longer running, or its pid now belongs to something else." };
    if (finding.pid === process.pid || finding.pid === process.ppid || finding.pid <= 1) {
      return { ok: false, code: "protected", message: "CampusShield will not stop itself or the system." };
    }

    try {
      killProcess(finding.pid, "SIGTERM");
      return { ok: true };
    } catch (error) {
      return { ok: false, code: error.code === "EPERM" ? "permission" : "failed", message: error.message };
    }
  }

  // Records what the permission change did (chmod on Mac and Linux needs nothing; Windows uses icacls).
  async function auditAcl(acl, context) {
    if (!acl || acl.supported === false) return;

    await auditChain.append({
      action: `acl_${acl.action}`,
      target: context.target || null,
      findingId: context.findingId || null,
      quarantineId: context.quarantineId || null,
      ok: acl.ok,
      detail: acl.message,
      by: context.by
    });
  }

  async function removeFile(finding, action, consent, list, caller) {
    const pids = [];

    for (const proc of list) {
      if (pathKey(proc.exe, platform) === pathKey(finding.targetPath, platform)) pids.push(proc);
    }

    if (pids.length && !consent.terminateRunning) {
      return { ok: false, code: "running", message: "This file is running. Allow stopping the program first, or leave the file alone." };
    }

    const verified = await verifyFile(finding);
    if (!verified.ok) return verified;

    for (const proc of pids) {
      const stopped = await terminate({ pid: proc.pid, exe: proc.exe }, list);
      if (!stopped.ok && stopped.code !== "gone") return { ok: false, code: stopped.code, message: `Could not stop the running program: ${stopped.message}` };
    }

    const context = { target: finding.targetPath, findingId: finding.id, by: caller };

    if (action === "quarantine") {
      const moved = await scanner.quarantineThreat(finding.scanId, finding.threatId);
      const acl = moved.quarantine?.acl || null;
      await auditAcl(acl, { ...context, quarantineId: moved.quarantine?.id });

      return {
        ok: true,
        quarantineId: moved.quarantine?.id || null,
        stopped: pids.map(item => item.pid),
        ...(acl && acl.supported && !acl.ok ? { warning: `The file was moved, but Windows permissions could not be locked: ${acl.message}` } : {})
      };
    }

    try {
      const deleted = await scanner.deleteThreat(finding.scanId, finding.threatId);
      await auditAcl(deleted.acl, context);
    } catch (error) {
      // The saved scan was trimmed from history. The file was just verified, so remove it directly.
      if (error.statusCode !== 404) throw error;
      await fs.unlink(finding.targetPath);
    }

    return { ok: true, stopped: pids.map(item => item.pid) };
  }

  // Applies one action to the listed findings. `confirmed` must be exactly true. Findings are looked up
  // in the current scan first, then in saved scans, so cleaning still works after a restart.
  async function remediate({ confirmed, findingIds, action, terminateRunning = false, caller = "unknown" } = {}) {
    if (confirmed !== true) throw httpError("Confirm the exact items and action before anything is changed.", 400, "confirmation_required");

    if (!["quarantine", "delete", "kill_process", "dismiss"].includes(action)) {
      throw httpError("action must be quarantine, delete, kill_process, or dismiss.", 400);
    }

    if (!Array.isArray(findingIds) || !findingIds.length || findingIds.length > 200 || findingIds.some(id => typeof id !== "string")) {
      throw httpError("findingIds must list between 1 and 200 finding ids.", 400);
    }

    await loadLatest();
    if (!result && !store?.fullScans) throw httpError("Run a device scan first.", 409);

    const list = action === "dismiss" ? [] : await currentProcesses();
    const outcomes = [];
    const touched = new Map();

    for (const id of [...new Set(findingIds)]) {
      const owner = await ownerOf(id);
      const finding = owner?.findings.find(item => item.id === id);
      let outcome;

      if (!finding) {
        outcome = { ok: false, code: "not_found", message: "That finding is not in the latest scan or in saved scans." };
      } else if (!finding.allowedActions.includes(action)) {
        outcome = { ok: false, code: "not_allowed", message: `${action} is not available for this finding.` };
      } else if (finding.dismissed || finding.resolved) {
        outcome = { ok: false, code: "already_handled", message: "This finding was already handled." };
      } else {
        try {
          if (action === "dismiss") outcome = { ok: true };
          else if (action === "kill_process") outcome = await terminate(finding, list);
          else outcome = await removeFile(finding, action, { terminateRunning }, list, caller);
        } catch (error) {
          outcome = { ok: false, code: "failed", message: error.message };
        }

        if (outcome.ok) {
          if (action === "dismiss") finding.dismissed = true;
          else finding.resolved = action;
          touched.set(owner.scanId, owner);
        }
      }

      const target = finding ? finding.targetPath || (finding.pid ? `pid ${finding.pid} ${finding.exe}` : finding.title) : id;

      await auditChain.append({
        action,
        findingId: id,
        scanId: owner?.scanId || null,
        category: finding?.category || null,
        target,
        sha256: finding?.sha256 || null,
        ok: outcome.ok,
        code: outcome.code || null,
        detail: outcome.message || outcome.warning || null,
        by: caller
      });

      outcomes.push({ id, action, target, ...outcome });
    }

    for (const record of touched.values()) {
      refreshVerdict(record);
      await persist(record);
    }

    const latest = result;
    const summary = latest || { overallStatus: null, score: null, openCount: 0 };

    await audit({ kind: "remediation", message: `${action}: ${outcomes.filter(item => item.ok).length} of ${outcomes.length} item(s) by ${caller}`, severity: "LOW" });
    return { results: outcomes, overallStatus: summary.overallStatus, score: summary.score, openCount: summary.openCount };
  }

  async function listQuarantine() {
    return scanner.listQuarantine();
  }

  // Restore or permanently delete quarantined files. Both need the same confirmation.
  async function manageQuarantine({ confirmed, quarantineIds, action, caller = "unknown" } = {}) {
    if (confirmed !== true) throw httpError("Confirm the exact items and action before anything is changed.", 400, "confirmation_required");
    if (!["restore", "permanent_delete"].includes(action)) throw httpError("action must be restore or permanent_delete.", 400);

    if (!Array.isArray(quarantineIds) || !quarantineIds.length || quarantineIds.length > 200 || quarantineIds.some(id => typeof id !== "string")) {
      throw httpError("quarantineIds must list between 1 and 200 ids.", 400);
    }

    const outcomes = [];

    for (const id of [...new Set(quarantineIds)]) {
      const entry = (await scanner.listQuarantine()).find(item => item.id === id);
      let outcome;

      if (!entry) {
        outcome = { ok: false, code: "not_found", message: "That quarantine entry no longer exists." };
      } else {
        try {
          if (action === "restore") {
            const restored = await scanner.restoreQuarantine(id);
            await auditAcl(restored.acl, { target: entry.originalPath, quarantineId: id, by: caller });
            outcome = { ok: true, restoredTo: restored.restoredTo };
          } else {
            const removed = await scanner.deleteQuarantine(id);
            await auditAcl(removed.acl, { target: entry.originalPath, quarantineId: id, by: caller });
            outcome = { ok: true };
          }
        } catch (error) {
          outcome = { ok: false, code: "failed", message: error.message };
        }
      }

      await auditChain.append({ action, quarantineId: id, target: entry?.originalPath || null, sha256: entry?.sha256 || null, ok: outcome.ok, code: outcome.code || null, by: caller });
      outcomes.push({ id, action, target: entry?.originalPath || null, ...outcome });
    }

    await audit({ kind: "remediation", message: `${action}: ${outcomes.filter(item => item.ok).length} of ${outcomes.length} quarantined item(s) by ${caller}`, severity: "LOW" });
    return { results: outcomes };
  }

  return {
    runFullDeviceScan,
    subscribe,
    start,
    cancel,
    status,
    progress,
    lastResult,
    history,
    resultById,
    submitMobile,
    remediate,
    listQuarantine,
    manageQuarantine,
    auditLog: limit => auditChain.list(limit),
    verifyAudit: () => auditChain.verify()
  };
}

module.exports = { createFullScanService, SEVERITY_PENALTY };
