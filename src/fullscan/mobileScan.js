"use strict";

// Strict validation for a scan a phone ran on itself and sends to the server (POST /api/mobilescan).
// The server keeps only fields it understands, assigns its own ids, and never lets a phone attach
// actions that change this computer: every saved finding has no target and no allowed actions.

const MAX_FINDINGS = 100;
const MAX_NOT_CHECKED = 50;
const SEVERITIES = new Set(["critical", "high", "medium", "low", "info"]);
const STATUSES = new Set(["safe", "at_risk", "critical", "unverified"]);
const DEVICE_TYPES = new Set(["android", "ios"]);
const TOP_LEVEL = new Set([
  "id", "scanId", "mode", "deviceType", "startedAt", "finishedAt", "overallStatus", "score", "openCount",
  "findingsCount", "findings", "notChecked", "coverage", "cancelled", "findingsTruncated"
]);
const CLOCK_SKEW_MS = 10 * 60 * 1000;

function fail(message) {
  const error = new Error(message);
  error.statusCode = 400;
  return error;
}

const isObject = value => value !== null && typeof value === "object" && !Array.isArray(value);

function text(value, name, { max, required = true } = {}) {
  if (value === undefined || value === null || value === "") {
    if (required) throw fail(`${name} is required.`);
    return null;
  }
  if (typeof value !== "string") throw fail(`${name} must be text.`);
  // eslint-disable-next-line no-control-regex
  const clean = value.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, "").trim();
  if (!clean && required) throw fail(`${name} is required.`);
  if (clean.length > max) throw fail(`${name} is too long (limit ${max}).`);
  return clean || null;
}

function time(value, name) {
  const clean = text(value, name, { max: 40 });
  const parsed = Date.parse(clean);
  if (!Number.isFinite(parsed)) throw fail(`${name} must be a date and time.`);
  return parsed;
}

function count(value, name, max) {
  if (value === undefined) return 0;
  if (!Number.isInteger(value) || value < 0 || value > max) throw fail(`${name} must be a whole number from 0 to ${max}.`);
  return value;
}

function stringList(value, name, { maxItems, maxLength }) {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value) || value.length > maxItems) throw fail(`${name} must be a list of up to ${maxItems} items.`);
  return value.map((item, index) => text(item, `${name}[${index}]`, { max: maxLength }));
}

function validateMobileScan(body, { now = Date.now() } = {}) {
  if (!isObject(body)) throw fail("Send the scan as a JSON object.");

  const unknown = Object.keys(body).filter(key => !TOP_LEVEL.has(key));
  if (unknown.length) throw fail(`Unknown field: ${unknown[0]}.`);

  if (body.mode !== "mobile_audit") throw fail("mode must be mobile_audit.");
  if (!DEVICE_TYPES.has(body.deviceType)) throw fail("deviceType must be android or ios.");
  if (body.cancelled === true) throw fail("A cancelled audit cannot be saved.");
  if (body.findingsTruncated === true) throw fail("A truncated audit cannot be saved.");

  const startedMs = time(body.startedAt, "startedAt");
  const finishedMs = time(body.finishedAt, "finishedAt");
  if (finishedMs < startedMs) throw fail("finishedAt cannot be before startedAt.");
  if (finishedMs > now + CLOCK_SKEW_MS) throw fail("finishedAt is in the future.");

  if (!STATUSES.has(body.overallStatus)) throw fail("overallStatus must be safe, at_risk, critical or unverified.");

  let score = null;
  if (body.score !== null && body.score !== undefined) {
    if (!Number.isInteger(body.score) || body.score < 0 || body.score > 100) throw fail("score must be a whole number from 0 to 100, or null.");
    score = body.score;
  }
  if (body.overallStatus === "unverified" ? score !== null : score === null) {
    throw fail(body.overallStatus === "unverified" ? "An unverified scan has no score." : "score is required unless the scan is unverified.");
  }

  if (!Array.isArray(body.findings) || body.findings.length > MAX_FINDINGS) throw fail(`findings must be a list of up to ${MAX_FINDINGS}.`);

  const findings = body.findings.map((item, index) => {
    const label = `findings[${index}]`;
    if (!isObject(item)) throw fail(`${label} must be an object.`);

    const category = text(item.category, `${label}.category`, { max: 40 });
    if (!/^[a-z][a-z_]*$/.test(category)) throw fail(`${label}.category is not valid.`);

    const severity = String(item.severity || "").toLowerCase();
    if (!SEVERITIES.has(severity)) throw fail(`${label}.severity must be critical, high, medium, low or info.`);

    return {
      category,
      severity,
      title: text(item.title, `${label}.title`, { max: 200 }),
      reason: text(item.reason, `${label}.reason`, { max: 1000 }),
      evidence: text(item.evidence, `${label}.evidence`, { max: 1000, required: false }) || "",
      steps: stringList(item.steps, `${label}.steps`, { maxItems: 10, maxLength: 300 }),
      guide: text(item.guide, `${label}.guide`, { max: 500, required: false })
    };
  });

  // A phone cannot call itself safe while reporting a serious problem.
  if (body.overallStatus === "safe" && findings.some(item => item.severity === "critical" || item.severity === "high")) {
    throw fail("overallStatus cannot be safe when a critical or high finding is reported.");
  }

  if (body.notChecked !== undefined && (!Array.isArray(body.notChecked) || body.notChecked.length > MAX_NOT_CHECKED)) {
    throw fail(`notChecked must be a list of up to ${MAX_NOT_CHECKED}.`);
  }

  const notChecked = (body.notChecked || []).map((item, index) => {
    if (!isObject(item)) throw fail(`notChecked[${index}] must be an object.`);
    return {
      id: text(item.id, `notChecked[${index}].id`, { max: 80 }),
      title: text(item.title, `notChecked[${index}].title`, { max: 200 }),
      reason: text(item.reason, `notChecked[${index}].reason`, { max: 500 })
    };
  });

  const rawCoverage = body.coverage === undefined ? {} : body.coverage;
  if (!isObject(rawCoverage)) throw fail("coverage must be an object.");

  const coverage = {
    roots: stringList(rawCoverage.roots, "coverage.roots", { maxItems: 10, maxLength: 80 }),
    filesScanned: count(rawCoverage.filesScanned, "coverage.filesScanned", 1000000),
    permissionSkipped: count(rawCoverage.permissionSkipped, "coverage.permissionSkipped", 1000000),
    protectedSkipped: count(rawCoverage.protectedSkipped, "coverage.protectedSkipped", 1000000),
    truncated: false,
    stopReason: null
  };

  return {
    clientScanId: text(body.scanId ?? body.id, "id", { max: 80, required: false }),
    mode: "mobile_audit",
    deviceType: body.deviceType,
    startedAt: new Date(startedMs).toISOString(),
    finishedAt: new Date(finishedMs).toISOString(),
    overallStatus: body.overallStatus,
    score,
    findings,
    notChecked,
    coverage
  };
}

module.exports = { validateMobileScan, MAX_FINDINGS };
