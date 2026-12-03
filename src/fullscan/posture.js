"use strict";

// Operating-system security checks for the scan. macOS and Windows reuse the existing device audit
// (FileVault, SIP, Gatekeeper, BitLocker, Defender and so on). Linux checks the firewall through the
// Phase 4 reader and looks at file permissions that can be read directly. A check that cannot run is
// reported as not checked with the reason; it is never scored as passed.

const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");

const { auditHost } = require("../deviceAudit");
const { collectFirewall } = require("../networkAudit");

const SEVERITIES = new Set(["critical", "high", "medium", "low", "info"]);

function toSeverity(value) {
  const text = String(value || "").toLowerCase();
  return SEVERITIES.has(text) ? text : "medium";
}

function fromAudit(audit) {
  const findings = [];
  const notChecked = [];

  for (const check of audit.checks || []) {
    if (check.status === "unknown") {
      notChecked.push({ id: check.id, title: check.title, reason: check.detail || "Could not be read on this computer." });
      continue;
    }

    if (check.status !== "fail" && check.status !== "warn") continue;

    findings.push({
      category: "posture",
      checkId: check.id,
      severity: toSeverity(check.severity),
      title: check.title,
      reason: check.detail,
      evidence: `${audit.platformLabel || audit.platform} check "${check.id}" reported ${check.status}.`,
      guide: check.recommendation || null
    });
  }

  return { findings, notChecked, score: audit.score ?? null };
}

async function modeOf(file, stat = fs.stat) {
  try {
    return (await stat(file)).mode & 0o777;
  } catch {
    return null;
  }
}

async function linuxChecks({ home = os.homedir(), firewall = collectFirewall, stat = fs.stat, readdir = fs.readdir } = {}) {
  const findings = [];
  const notChecked = [];
  const fw = await firewall();

  if (fw.known && fw.on === false) {
    findings.push({
      category: "posture",
      checkId: "firewall",
      severity: "high",
      title: "Firewall is off",
      reason: "No firewall is filtering incoming connections to this computer.",
      evidence: fw.detail || "ufw or firewalld reported the firewall as inactive.",
      guide: "Turn it on with: sudo ufw enable"
    });
  } else if (!fw.known) {
    notChecked.push({ id: "firewall", title: "Firewall", reason: fw.detail || "ufw and firewalld could not be read." });
  }

  const homeMode = await modeOf(home, stat);

  if (homeMode === null) {
    notChecked.push({ id: "home-permissions", title: "Home folder permissions", reason: "The home folder could not be read." });
  } else if (homeMode & 0o007) {
    findings.push({
      category: "posture",
      checkId: "home-permissions",
      severity: "medium",
      title: "Home folder is readable by every user",
      reason: "Other accounts on this computer can open files in your home folder.",
      evidence: `${home} has mode ${homeMode.toString(8)}.`,
      guide: `Tighten it with: chmod 750 ${home}`
    });
  }

  const sshDir = path.join(home, ".ssh");
  let names = [];

  try {
    names = await readdir(sshDir);
  } catch {
    /* no .ssh folder is not a problem */
  }

  for (const name of names.filter(item => /^id_[a-z0-9_]+$/i.test(item))) {
    const mode = await modeOf(path.join(sshDir, name), stat);

    if (mode !== null && mode & 0o077) {
      findings.push({
        category: "posture",
        checkId: `ssh-key-${name}`,
        severity: "high",
        title: "SSH private key can be read by other users",
        reason: "Anyone with an account on this computer could copy this key and sign in as you.",
        evidence: `${path.join(sshDir, name)} has mode ${mode.toString(8)}.`,
        guide: `Restrict it with: chmod 600 ${path.join(sshDir, name)}`
      });
    }
  }

  return { findings, notChecked, score: null };
}

async function runPosture({ deviceType, audit = auditHost, platform = process.platform, ...options } = {}) {
  if (deviceType === "linux") return linuxChecks(options);

  const result = await audit();

  if (!result.supported) {
    return {
      findings: [],
      notChecked: [{ id: "os-posture", title: "Operating system checks", reason: result.message || `Not available on ${platform}.` }],
      score: null
    };
  }

  return fromAudit(result);
}

module.exports = { runPosture, fromAudit, linuxChecks };
