"use strict";

require("dotenv").config();

const express = require("express");
const os = require("node:os");
const path = require("node:path");
const fs = require("node:fs");
const crypto = require("node:crypto");
const { createStore } = require("./store");
const { createScannerService } = require("./scanner/manager");
const ai = require("./ai");
const auth = require("./auth");
const assistant = require("./assistant");
const { collectNetworkExposure } = require("./networkAudit");

const PUBLIC_DIR = path.join(__dirname, "..", "public");
// "Contain" was removed from the event queue: it only changed a label and never touched a
// device. Real containment exists only for verified shield alerts.
const ACTIONS = ["Investigate", "Reopen"];
const REMOVED_DEMO_STATUS = "Contained (demo)";

function originLabel(origin) {
  if (origin === "macos-log-scan") return "Found by the macOS log scan on this computer";
  if (origin === "api") return "Added through the events API (not verified by CampusShield)";
  return "Source not recorded (older event, not verified)";
}
const DEVICE_PLATFORMS = ["darwin", "win32", "linux", "ios", "android", "web"];
const DEVICE_KINDS = ["computer", "phone", "tablet", "browser"];
const DEVICE_SOURCES = ["web", "native", "electron"];
const PLATFORM_LABELS = {
  darwin: "macOS",
  win32: "Windows",
  linux: "Linux",
  ios: "iOS",
  android: "Android",
  web: "Web"
};
const HOST_DEVICE_ID = "local-host";
const { auditHost, gradeFor, scoreFindings, RULES_VERSION } = require("./deviceAudit");
const { createShieldService } = require("./shield/service");
const { registerShieldRoutes } = require("./shield/routes");
const { createFullScanService } = require("./fullscan/service");
const { registerFullScanRoutes } = require("./fullscan/routes");
const { createUsbService } = require("./usb/service");
const { registerUsbRoutes } = require("./usb/routes");
const { createWebService } = require("./web/service");
const { registerWebRoutes } = require("./web/routes");
const { createNetworkService } = require("./network/service");
const { registerNetworkRoutes } = require("./network/routes");
const { createBaselineLimiter } = require("./rateLimit");
const { createCompression } = require("./compress");
const { setStaticHeaders } = require("./staticHeaders");
const { mergeProtectionChecks } = require("./posture");

function platformLabel(platform) {
  return PLATFORM_LABELS[platform] || platform || "Unknown";
}

function deviceAuditAvailable() {
  return process.platform === "darwin" || process.platform === "win32";
}

function readApiAuth() {
  return {
    admin: (process.env.CAMPUSSHIELD_API_TOKEN || "").trim(),
    viewer: (process.env.CAMPUSSHIELD_VIEW_TOKEN || "").trim()
  };
}

function requestToken(req) {
  const header = String(req.headers.authorization || "");
  const bearer = header.match(/^Bearer\s+(.+)$/i);

  if (bearer) return bearer[1].trim();
  return String(req.headers["x-api-token"] || "").trim();
}

function tokenMatches(candidate, expected) {
  if (!candidate || !expected) return false;

  const left = crypto.createHash("sha256").update(candidate).digest();
  const right = crypto.createHash("sha256").update(expected).digest();

  return crypto.timingSafeEqual(left, right);
}

function detect(event, action = null) {
  let severity = "LOW";
  let rule = "No high-risk rule matched";
  let recommendation = "Continue monitoring";

  if (event.type === "login_failure" && event.count >= 5) {
    severity = event.count >= 8 ? "HIGH" : "MEDIUM";
    rule = "Repeated authentication failures";
    recommendation =
      "Review authentication logs and verify the activity";
  } else if (event.type === "malicious_domain") {
    severity = "HIGH";
    rule = "Threat-intelligence indicator match";
    recommendation =
      "Validate the indicator and investigate DNS/proxy logs";
  } else if (event.type === "outbound_spike" && event.count >= 3) {
    severity = "MEDIUM";
    rule = "Outbound traffic deviation";
    recommendation = "Compare traffic with the asset baseline";
  } else if (event.type === "unpatched_endpoint") {
    severity = "MEDIUM";
    rule = "Missing critical patch";
    recommendation = "Verify the asset and plan an approved patch";
  }

  // Older stores may hold the removed demo status. It never changed a device, so it reads as Open.
  const legacyDemoAction = Boolean(action && action.status === REMOVED_DEMO_STATUS);

  return {
    ...event,
    severity,
    rule,
    recommendation,
    status: action && !legacyDemoAction ? action.status : "Open",
    statusUpdatedAt: action ? action.time : null,
    legacyDemoAction,
    originLabel: originLabel(event.origin)
  };
}

function publicDoc(doc) {
  if (!doc) return null;
  const { _id, ...rest } = doc;
  return rest;
}

function dataSourceLabel(store) {
  const storage = store.kind === "mongodb" ? "MongoDB" : "local JSON store";
  return `${storage}; no live SIEM source connected`;
}

function storageLabel(store) {
  return store.kind === "mongodb" ? "MongoDB Atlas" : "Local JSON store";
}

function paging(query, defaultLimit, maxLimit) {
  const rawLimit = Number.parseInt(query.limit, 10);
  const rawOffset = Number.parseInt(query.offset, 10);
  const limit = Number.isFinite(rawLimit)
    ? Math.min(Math.max(rawLimit, 1), maxLimit)
    : defaultLimit;
  const offset = Number.isFinite(rawOffset) && rawOffset > 0 ? rawOffset : 0;
  return { limit, offset };
}

function text(value, max = 120) {
  return String(value ?? "").trim().slice(0, max);
}

function sendError(res, next, error) {
  if (error?.statusCode) {
    return res.status(error.statusCode).json({ error: error.message });
  }

  return next(error);
}

function buildDaily(alerts) {
  const days = [];
  const now = new Date();

  for (let index = 6; index >= 0; index -= 1) {
    const day = new Date(
      Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - index)
    );
    const key = day.toISOString().slice(0, 10);
    days.push({
      date: key,
      label: day.toLocaleDateString("en-US", { weekday: "short", timeZone: "UTC" }),
      count: 0
    });
  }

  const byDate = new Map(days.map(day => [day.date, day]));

  for (const alert of alerts) {
    const key = String(alert.time || "").slice(0, 10);
    const day = byDate.get(key);
    if (day) day.count += 1;
  }

  return days;
}

function auditEntry(store, entry) {
  return store.audit.append({
    id: crypto.randomUUID(),
    time: new Date().toISOString(),
    kind: entry.kind,
    message: entry.message,
    eventId: entry.eventId || null,
    severity: entry.severity || null,
    status: entry.status || null
  });
}

async function loadAlerts(store) {
  const [events, actions] = await Promise.all([
    store.events.all(),
    store.actions.all()
  ]);

  const actionByEvent = new Map(
    actions.map(action => [action.eventId, action])
  );

  return events
    .map(event => detect(publicDoc(event), actionByEvent.get(event.id)))
    .sort((a, b) => Date.parse(b.time || 0) - Date.parse(a.time || 0));
}

function protectionSummary(devices) {
  const checked = devices.filter(device => Number.isFinite(device.score));
  const average = checked.length
    ? Math.round(
        checked.reduce((sum, device) => sum + device.score, 0) / checked.length
      )
    : null;
  const weakest = checked
    .slice()
    .sort((a, b) => a.score - b.score)[0] || null;

  return {
    total: devices.length,
    checked: checked.length,
    average,
    grade: gradeFor(average),
    weakest: weakest
      ? { id: weakest.id, name: weakest.name, score: weakest.score }
      : null
  };
}

function createApp({ store, dataDir, shieldOptions = {}, usbOptions = {}, webOptions = {}, networkOptions = {}, fullScanOptions = {}, localAppToken = "" }) {
  const app = express();
  app.use(createCompression());
  const version = require("../package.json").version;
  const scannerDataDir = dataDir || path.join(__dirname, "..", "data");

  // The ransomware shield. It is off until the person turns it on, and nothing is watched before.
  const shield = createShieldService({
    store,
    audit: entry => auditEntry(store, entry),
    onChange: () => refreshHostDevice().catch(error => console.error("Score refresh failed:", error.message)),
    onAlert: alert => app.emit("shield-alert", alert),
    ...shieldOptions
  });

  let usb = null;

  const scanner = createScannerService({
    store,
    dataDir: scannerDataDir,
    audit: entry => auditEntry(store, entry),
    onThreatsChanged: () => refreshHostDevice(),
    extraThreats: async () => [...(await shield.penaltyThreats()), ...(usb ? await usb.penaltyThreats() : [])]
  });

  // USB auto-scan reuses the file scanner and its quarantine. It is off until the person turns it on.
  usb = createUsbService({
    store,
    scanner,
    audit: entry => auditEntry(store, entry),
    onChange: () => refreshHostDevice().catch(error => console.error("Score refresh failed:", error.message)),
    onEvent: event => app.emit("usb-event", event),
    ...usbOptions
  });

  app.locals.scanner = scanner;
  app.locals.shield = shield;
  app.locals.usb = usb;

  // Web & phishing protection checks links you paste. It never opens a page or watches browsing.
  const web = createWebService({
    store,
    audit: entry => auditEntry(store, entry),
    onChange: () => refreshHostDevice().catch(error => console.error("Score refresh failed:", error.message)),
    ...webOptions
  });

  app.locals.web = web;

  // Network & firewall monitor. Read-only: it never connects to anything or changes a setting.
  const network = createNetworkService({
    store,
    audit: entry => auditEntry(store, entry),
    onChange: () => refreshHostDevice().catch(error => console.error("Score refresh failed:", error.message)),
    ...networkOptions
  });

  app.locals.network = network;

  // Full-device scan and consent-based clean-up. It reuses the scanner, network and posture modules.
  const fullScan = createFullScanService({
    scanner,
    network,
    store,
    dataDir: scannerDataDir,
    audit: entry => auditEntry(store, entry),
    ...fullScanOptions
  });
  app.locals.fullScan = fullScan;

  // Adds the current shield posture check to a list of device checks and rescores them. Only a
  // device that has real checks gets it; nothing is invented for a device that was never audited.
  async function withShieldCheck(checks) {
    await Promise.all([shield.ready, usb.ready, web.ready, network.ready]);
    return mergeProtectionChecks(checks, { shield, usb, web, network }, scoreFindings);
  }

  // Keeps the host device score in sync with posture findings and open threats.
  async function refreshHostDevice() {
    const penalty = await scanner.penalty();
    let device = await store.devices.get(HOST_DEVICE_ID);
    const now = new Date().toISOString();
    let postureScore = null;
    let checks = Array.isArray(device?.checks) ? device.checks : [];
    let summary = device?.summary || null;

    if (Number.isFinite(device?.postureScore)) {
      postureScore = device.postureScore;
    } else if (Number.isFinite(device?.score)) {
      postureScore = device.score;
    }

    if (!device && deviceAuditAvailable()) {
      try {
        const audit = await auditHost();

        if (audit.supported) {
          postureScore = audit.score;
          checks = audit.checks;
          summary = {
            passed: audit.passed,
            attention: audit.attention,
            unverified: audit.unverified
          };
          device = {
            id: HOST_DEVICE_ID,
            name: audit.hostname || os.hostname(),
            kind: "computer",
            platform: audit.platform,
            platformLabel: audit.platformLabel,
            source: "electron",
            role: "host",
            model: audit.model || null,
            checkedAt: audit.checkedAt || now,
            createdAt: now,
            lastSeen: now
          };
        }
      } catch (error) {
        console.error("Posture audit during scan failed:", error.message);
      }
    }

    if (!device) {
      device = {
        id: HOST_DEVICE_ID,
        name: os.hostname() || "This computer",
        kind: "computer",
        platform: process.platform,
        platformLabel: platformLabel(process.platform),
        source: "electron",
        role: "host",
        model: null,
        checkedAt: null,
        createdAt: now,
        lastSeen: now
      };
    }

    if (checks.length) {
      const withShield = await withShieldCheck(checks);
      checks = withShield.checks;
      postureScore = withShield.postureScore;
      summary = withShield.summary;
    }

    const base = Number.isFinite(postureScore) ? postureScore : 100;
    const score = Math.max(0, Math.min(100, Math.round(base - penalty)));

    const updated = {
      ...device,
      checks,
      summary,
      postureScore: Number.isFinite(postureScore) ? postureScore : null,
      scanPenalty: penalty,
      score,
      grade: gradeFor(score),
      rulesVersion: RULES_VERSION,
      lastSeen: now
    };

    await store.devices.upsert(updated);
    return updated;
  }

  // Read-only posture check of the server host. Shared by the protection route,
  // the security test, and the assistant so every caller sees the same facts.
  async function runDeviceCheck() {
    let audit;

    try {
      audit = await auditHost();
    } catch (error) {
      console.error("Device check failed:", error.message);
      throw Object.assign(
        new Error("Device check failed before it could finish."),
        { statusCode: 500 }
      );
    }

    if (!audit.supported) {
      return {
        supported: false,
        platform: audit.platform,
        message: audit.message,
        device: null
      };
    }

    const existing = await store.devices.get(HOST_DEVICE_ID);
    const checkedAt = audit.checkedAt || new Date().toISOString();
    const penalty = await scanner.penalty();
    const posture = await withShieldCheck(audit.checks);
    const score = Math.max(0, Math.min(100, posture.postureScore - penalty));

    const device = {
      id: HOST_DEVICE_ID,
      name: audit.hostname || "This computer",
      kind: "computer",
      platform: audit.platform,
      platformLabel: audit.platformLabel,
      source: "electron",
      role: "host",
      model: audit.model || null,
      postureScore: posture.postureScore,
      scanPenalty: penalty,
      score,
      grade: gradeFor(score),
      rulesVersion: audit.rulesVersion,
      checkedAt,
      lastSeen: checkedAt,
      createdAt: existing ? existing.createdAt : checkedAt,
      checks: posture.checks,
      summary: posture.summary
    };

    await store.devices.upsert(device);

    await auditEntry(store, {
      kind: "device",
      message:
        `Device check on ${device.name}: ${device.score}/100 (${device.grade}) · ` +
        `${posture.summary.passed} passed · ${posture.summary.attention} need attention · ` +
        `${posture.summary.unverified} unverified` +
        `${penalty ? ` · ${penalty} points from open threats` : ""}`,
      severity: posture.summary.attention > 0 ? "MEDIUM" : null
    });

    const devices = (await store.devices.all()).map(publicDoc);

    return {
      supported: true,
      device,
      summary: protectionSummary(devices)
    };
  }

  async function readNetworkSnapshot() {
    const settings = await store.settings.get();
    return settings.network || null;
  }

  async function saveNetworkSnapshot(snapshot) {
    await store.settings.save({ network: snapshot });
    return snapshot;
  }

  function unavailableNetwork(error) {
    return {
      supported: false,
      readAt: new Date().toISOString(),
      platform: process.platform,
      total: 0,
      networkBound: 0,
      loopbackOnly: 0,
      riskyCount: 0,
      services: [],
      findings: [],
      notes: [],
      error: error.message
    };
  }

  async function gatherAssistantState() {
    const [devices, status, scans, quarantine, network] = await Promise.all([
      store.devices.all().then(items => items.map(publicDoc)),
      scanner.status(),
      scanner.listScans(5),
      scanner.listQuarantine(),
      readNetworkSnapshot()
    ]);

    return assistant.describeState({
      devices,
      status,
      scans,
      quarantine,
      network,
      platform: platformLabel(process.platform),
      protection: protectionSummary(devices)
    });
  }

  // One security test: a real device check, a real file scan of the chosen
  // scope, and a read-only read of the listening socket table. The scan keeps
  // running in the background; the caller polls /api/scans/:id.
  async function runSecurityTest({ scope = "full" } = {}) {
    const scanScope = scope === "quick" ? "quick" : "full";
    let check;

    if (deviceAuditAvailable()) {
      try {
        const result = await runDeviceCheck();
        check = result.supported
          ? { supported: true, device: result.device, summary: result.summary, message: null }
          : { supported: false, device: null, message: result.message };
      } catch (error) {
        check = { supported: false, device: null, message: error.message };
      }
    } else {
      check = {
        supported: false,
        device: null,
        message: `Device checks run on macOS and Windows only; this server is on ${platformLabel(process.platform)}.`
      };
    }

    let scan = null;
    let scanError = null;

    try {
      scan = await scanner.startScan({ scope: scanScope, trigger: "manual" });
    } catch (error) {
      scanError =
        error.statusCode === 409
          ? "A scan is already running. Wait for it to finish or cancel it."
          : error.message;

      if (error.statusCode !== 409) {
        console.error("Security test scan failed:", error.message);
      }
    }

    let network;
    try {
      network = await saveNetworkSnapshot(await collectNetworkExposure());
    } catch (error) {
      console.error("Network exposure audit failed:", error.message);
      network = await saveNetworkSnapshot(unavailableNetwork(error));
    }

    const exposure = network.supported
      ? `socket table read: ${network.total} listener(s), ${network.networkBound} reachable from the network, ${network.riskyCount} sensitive`
      : `socket table unavailable (${network.error})`;

    await auditEntry(store, {
      kind: "security-test",
      message:
        `Security test: ${
          check.supported ? `device check ${check.device.score}/100 (${check.device.grade})` : "device check unavailable"
        }, ${scan ? `${scanScope} scan started` : scanError}, ${exposure}`
    });

    return {
      device: check.device,
      check: { supported: check.supported, message: check.message },
      scan,
      scanError,
      network,
      scope: scanScope
    };
  }

  app.disable("x-powered-by");
  app.use(express.json({ limit: "1mb" }));

  // Allow the Capacitor shells (and configured hosts) to call the API.
  const allowedOrigins = new Set(
    (process.env.CORS_ORIGIN || "")
      .split(",")
      .map(origin => origin.trim())
      .filter(Boolean)
  );

  const isAllowedOrigin = origin => {
    const isLocalShell =
      origin === "capacitor://localhost" ||
      origin === "ionic://localhost" ||
      origin === "http://localhost" ||
      origin === "https://localhost" ||
      /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/.test(origin);

    return isLocalShell || allowedOrigins.has(origin);
  };

  app.use((req, res, next) => {
    const origin = req.headers.origin;

    if (origin) {
      if (isAllowedOrigin(origin)) {
        res.setHeader("Access-Control-Allow-Origin", origin);
        res.setHeader("Vary", "Origin");
        res.setHeader("Access-Control-Allow-Methods", "GET,POST,PATCH,DELETE,OPTIONS");
        res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Api-Token, X-CampusShield-App");
      }
    }

    if (req.method === "OPTIONS") return res.sendStatus(204);
    return next();
  });

  app.use((_req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("X-Frame-Options", "DENY");
    next();
  });

  // Access control: a signed-in account, or the optional shared secrets. When the
  // store has no account yet the API stays open so the first person can sign up.
  const apiAuth = readApiAuth();
  const tokenAuthConfigured = Boolean(apiAuth.admin || apiAuth.viewer);

  app.use("/api", async (req, res, next) => {
    try {
      // The desktop app proves it is the local app with a random per-launch token. This only counts
      // for connections from this computer, and it never grants more than the open-mode rules do.
      req.localApp =
        Boolean(localAppToken) &&
        tokenMatches(String(req.headers["x-campusshield-app"] || "").trim(), localAppToken) &&
        /^(::1$|127\.|::ffff:127\.)/.test(String(req.socket?.remoteAddress || ""));

      const token = requestToken(req);

      if (tokenMatches(token, apiAuth.admin)) {
        req.apiRole = "admin";
        return next();
      }

      if (tokenMatches(token, apiAuth.viewer)) {
        if (req.method === "GET" || req.method === "HEAD") {
          req.apiRole = "viewer";
          return next();
        }

        return res.status(403).json({ error: "This token is read-only." });
      }

      const resolved = await auth.resolveSession(req, store);

      if (resolved) {
        req.user = auth.publicUser(resolved.user);
        req.session = resolved.session;
        req.apiRole = resolved.user.role === "owner" ? "admin" : "member";
        return next();
      }

      if (req.path === "/health" || req.path.startsWith("/auth/")) return next();

      if (!tokenAuthConfigured && (await store.users.count()) === 0) return next();

      res.setHeader("WWW-Authenticate", 'Bearer realm="CampusShield"');
      return res.status(401).json({
        error: "Sign in to use CampusShield.",
        code: "auth_required"
      });
    } catch (error) {
      return next(error);
    }
  });

  auth.registerAuthRoutes(app, {
    store,
    audit: entry => auditEntry(store, entry)
  });

  // Baseline limit for reads and settings changes; action routes keep their own limiters.
  app.use(["/api/shield", "/api/usb", "/api/web", "/api/network", "/api/fullscan", "/api/remediate"], createBaselineLimiter());

  registerShieldRoutes(app, { shield, isAllowedOrigin });
  registerUsbRoutes(app, { usb, isAllowedOrigin });
  registerWebRoutes(app, { web, isAllowedOrigin });
  registerNetworkRoutes(app, { network, isAllowedOrigin });
  registerFullScanRoutes(app, { fullScan, isAllowedOrigin });

  app.get("/api/health", async (_req, res) => {
    const scannerStatus = scanner.status();
    const accounts = await store.users.count();

    res.json({
      status: "ok",
      database: store.kind === "mongodb" ? "connected" : "local",
      storage: storageLabel(store),
      app: "CampusShield",
      version,
      platform: process.platform,
      platformLabel: platformLabel(process.platform),
      scannerAvailable: process.platform === "darwin" || process.platform === "win32",
      deviceAuditAvailable: deviceAuditAvailable(),
      authRequired: tokenAuthConfigured || accounts > 0,
      accountsEnabled: true,
      signupOpen: accounts === 0,
      fileScanner: {
        engineVersion: scannerStatus.engineVersion,
        signatureVersion: scannerStatus.signatureVersion,
        signatureCount: scannerStatus.signatureCount,
        watchSupported: scannerStatus.watchSupported
      },
      rulesVersion: RULES_VERSION,
      uptimeSeconds: Math.round(process.uptime()),
      dataSource: dataSourceLabel(store)
    });
  });

  app.get("/api/summary", async (_req, res) => {
    const [alerts, auditTotal, devices] = await Promise.all([
      loadAlerts(store),
      store.audit.count(),
      store.devices.all()
    ]);

    const severity = { HIGH: 0, MEDIUM: 0, LOW: 0 };
    const statusCounts = { Open: 0, "Under review": 0 };

    for (const alert of alerts) {
      severity[alert.severity] = (severity[alert.severity] || 0) + 1;
      statusCounts[alert.status] = (statusCounts[alert.status] || 0) + 1;
    }

    res.json({
      devicesReporting: devices.length,
      protection: protectionSummary(devices),
      eventsTotal: alerts.length,
      highPriority: alerts.filter(
        alert => alert.severity === "HIGH" && alert.status === "Open"
      ).length,
      underReview: statusCounts["Under review"],
      open: statusCounts.Open,
      severity,
      statusCounts,
      daily: buildDaily(alerts),
      lastEventTime: alerts[0] ? alerts[0].time : null,
      auditTotal,
      storage: storageLabel(store),
      platform: process.platform,
      platformLabel: platformLabel(process.platform),
      scannerAvailable: process.platform === "darwin" || process.platform === "win32",
      deviceAuditAvailable: deviceAuditAvailable(),
      rulesVersion: RULES_VERSION,
      dataSource: dataSourceLabel(store)
    });
  });

  app.get("/api/protection", async (_req, res) => {
    const [devices, scannerStatus, scans, quarantine, network] = await Promise.all([
      store.devices.all().then(items => items.map(publicDoc)),
      scanner.status(),
      scanner.listScans(20),
      scanner.listQuarantine(),
      readNetworkSnapshot()
    ]);

    res.json({
      devices,
      summary: protectionSummary(devices),
      scanner: scannerStatus,
      scans,
      quarantine,
      network,
      rulesVersion: RULES_VERSION,
      auditAvailable: deviceAuditAvailable(),
      platform: process.platform,
      platformLabel: platformLabel(process.platform),
      storage: storageLabel(store)
    });
  });

  // Runs read-only checks on the server host. Nothing is changed on the device.
  app.post("/api/protection/scan", async (_req, res, next) => {
    try {
      const result = await runDeviceCheck();

      if (!result.supported) {
        return res.status(501).json({
          supported: false,
          platform: result.platform,
          message: result.message
        });
      }

      return res.json({
        device: result.device,
        summary: result.summary,
        note:
          "Checks are read-only. Settings are reported as found and were not changed."
      });
    } catch (error) {
      return sendError(res, next, error);
    }
  });

  app.get("/api/scanner", async (_req, res) => {
    const [status, scans, quarantine] = await Promise.all([
      scanner.status(),
      scanner.listScans(20),
      scanner.listQuarantine()
    ]);

    res.json({ ...status, scans, quarantine });
  });

  app.patch("/api/scanner/settings", async (req, res, next) => {
    try {
      const preferences = await scanner.configure(req.body || {});
      return res.json({ preferences, scanner: scanner.status() });
    } catch (error) {
      return sendError(res, next, error);
    }
  });

  app.post("/api/scanner/signatures/update", async (_req, res, next) => {
    try {
      return res.json(await scanner.updateSignatures());
    } catch (error) {
      return sendError(res, next, error);
    }
  });

  app.post("/api/scans", async (req, res, next) => {
    try {
      const scope = text(req.body?.scope, 10) || "quick";
      const target = scope === "custom" ? text(req.body?.path, 1024) : null;
      const scan = await scanner.startScan({ scope, target });
      return res.status(202).json({ scan });
    } catch (error) {
      return sendError(res, next, error);
    }
  });

  app.get("/api/scans", async (req, res) => {
    const limit = Math.min(Math.max(Number.parseInt(req.query.limit, 10) || 10, 1), 50);
    res.json({ scans: await scanner.listScans(limit) });
  });

  app.get("/api/scans/:id", async (req, res) => {
    const scan = await scanner.getScan(req.params.id);

    if (!scan) {
      return res.status(404).json({ error: "Scan not found" });
    }

    return res.json({ scan });
  });

  app.post("/api/scans/:id/cancel", (req, res, next) => {
    try {
      return res.json(scanner.cancelScan(req.params.id));
    } catch (error) {
      return sendError(res, next, error);
    }
  });

  app.post("/api/threats/:scanId/:threatId/quarantine", async (req, res, next) => {
    try {
      const result = await scanner.quarantineThreat(req.params.scanId, req.params.threatId);
      const devices = (await store.devices.all()).map(publicDoc);
      return res.json({ ...result, summary: protectionSummary(devices) });
    } catch (error) {
      return sendError(res, next, error);
    }
  });

  app.delete("/api/threats/:scanId/:threatId", async (req, res, next) => {
    try {
      const result = await scanner.deleteThreat(req.params.scanId, req.params.threatId);
      const devices = (await store.devices.all()).map(publicDoc);
      return res.json({ ...result, summary: protectionSummary(devices) });
    } catch (error) {
      return sendError(res, next, error);
    }
  });

  app.get("/api/quarantine", async (_req, res) => {
    res.json({ quarantine: await scanner.listQuarantine() });
  });

  app.post("/api/quarantine/:id/restore", async (req, res, next) => {
    try {
      const result = await scanner.restoreQuarantine(req.params.id);
      return res.json(result);
    } catch (error) {
      return sendError(res, next, error);
    }
  });

  app.delete("/api/quarantine/:id", async (req, res, next) => {
    try {
      const result = await scanner.deleteQuarantine(req.params.id);
      return res.json(result);
    } catch (error) {
      return sendError(res, next, error);
    }
  });

  app.post("/api/scanner/watch", async (req, res, next) => {
    try {
      const enabled = req.body?.enabled !== false;
      const watch = await scanner.setRealtime(enabled);

      await auditEntry(store, {
        kind: "admin",
        message: `Real-time folder watching ${enabled ? "enabled" : "disabled"}`
      });

      return res.json({ watch });
    } catch (error) {
      return sendError(res, next, error);
    }
  });

  // Optional bring-your-own-key assistant. Requests go straight to the configured
  // OpenAI-compatible endpoint; nothing is stored server-side.
  app.post("/api/ai/test", async (req, res, next) => {
    try {
      const config = ai.normalizeConfig(req.body);

      await auditEntry(store, {
        kind: "ai",
        message: `AI connection tested against ${new URL(config.baseUrl).hostname}`
      });

      const result = await ai.testConnection(config);
      return res.json({ ok: true, ...result, disclaimer: ai.DISCLAIMER });
    } catch (error) {
      return sendError(res, next, error);
    }
  });

  app.post("/api/ai/explain", async (req, res, next) => {
    try {
      const config = ai.normalizeConfig(req.body);
      const scanId = text(req.body?.scanId, 100);
      const threatId = text(req.body?.threatId, 100);
      const scan = scanId ? await store.scans.get(scanId) : null;
      const threat = scan?.threats?.find(item => item.id === threatId);

      if (!scan || !threat) {
        return res.status(404).json({ error: "Threat not found." });
      }

      const result = await ai.explainThreat(config, threat);

      await auditEntry(store, {
        kind: "ai",
        message: `AI explanation requested for ${threat.name} (${threat.severity})`
      });

      return res.json({ ...result, disclaimer: ai.DISCLAIMER });
    } catch (error) {
      return sendError(res, next, error);
    }
  });

  app.post("/api/ai/summary", async (req, res, next) => {
    try {
      const config = ai.normalizeConfig(req.body);
      const [devices, scans, status] = await Promise.all([
        store.devices.all().then(items => items.map(publicDoc)),
        scanner.listScans(5),
        scanner.status()
      ]);

      const openThreats = [];

      for (const scan of scans) {
        for (const threat of scan.threats || []) {
          if (threat.status !== "detected") continue;

          openThreats.push({
            name: String(threat.name || "").slice(0, 200),
            severity: threat.severity,
            reasons: (threat.reasons || []).slice(0, 4),
            folder: path.basename(path.dirname(String(threat.filePath || "")))
          });

          if (openThreats.length >= 20) break;
        }
        if (openThreats.length >= 20) break;
      }

      const context = {
        generatedAt: new Date().toISOString(),
        platform: platformLabel(process.platform),
        protection: protectionSummary(devices),
        devices: devices.map(device => ({
          name: device.name,
          platform: device.platformLabel,
          kind: device.kind,
          score: Number.isFinite(device.score) ? device.score : null,
          grade: device.grade,
          summary: device.summary || null
        })),
        scanner: {
          signatureVersion: status.signatureVersion,
          signatureCount: status.signatureCount,
          realtime: Boolean(status.watch?.enabled),
          schedule: status.preferences.schedule,
          exclusions: status.preferences.exclusions.length
        },
        scans: scans.map(scan => ({
          scope: scan.scope,
          status: scan.status,
          filesScanned: scan.filesScanned,
          threatCount: scan.threatCount,
          truncated: Boolean(scan.truncated),
          finishedAt: scan.finishedAt
        })),
        openThreats
      };

      const result = await ai.summarize(config, context);

      await auditEntry(store, { kind: "ai", message: "AI summary requested" });

      return res.json({ ...result, disclaimer: ai.DISCLAIMER });
    } catch (error) {
      return sendError(res, next, error);
    }
  });

  // Grounded assistant. The snapshot comes from stored checks and scans; the AI
  // only explains it. Without a configured endpoint the app still answers from facts.
  function optionalAiConfig(body) {
    if (!body || !body.ai) return null;
    return ai.normalizeConfig(body.ai);
  }

  app.post("/api/assistant/suggest", async (req, res, next) => {
    try {
      const config = optionalAiConfig(req.body);
      const state = await gatherAssistantState();
      const recommendations = assistant.recommendationsFor(state);
      let reply = null;
      let model = null;
      let aiError = null;

      if (config) {
        try {
          const result = await ai.advise(config, state);
          reply = result.reply;
          model = result.model;
        } catch (error) {
          aiError = error.message;
        }

        await auditEntry(store, { kind: "ai", message: "AI suggestions requested" });
      }

      return res.json({
        generatedAt: state.generatedAt,
        snapshot: state,
        recommendations,
        ai: {
          available: Boolean(config),
          reply,
          model,
          error: aiError,
          disclaimer: ai.DISCLAIMER
        },
        aiSetup: config
          ? null
          : "Connect an OpenAI-compatible endpoint in Settings to get AI suggestions. " +
            "The recommendations above come from real checks and scans."
      });
    } catch (error) {
      return sendError(res, next, error);
    }
  });

  app.post("/api/assistant/security-test", async (req, res, next) => {
    try {
      const scope = req.body?.scope === "quick" ? "quick" : "full";
      const run = await runSecurityTest({ scope });
      const state = await gatherAssistantState();

      return res.json({
        ...run,
        summary: assistant.testStartedAnswer(run),
        snapshot: state,
        recommendations: assistant.recommendationsFor(state)
      });
    } catch (error) {
      return sendError(res, next, error);
    }
  });

  app.post("/api/assistant/chat", async (req, res, next) => {
    try {
      const message = text(req.body?.message, 2000);

      if (!message) {
        return res.status(400).json({ error: "Ask a question or ask for a security test." });
      }

      const config = optionalAiConfig(req.body);
      const history = req.body?.history;
      const intent = assistant.detectIntent(message);

      if (intent === "run-security-test") {
        const run = await runSecurityTest();
        const state = await gatherAssistantState();
        const fallback = assistant.testStartedAnswer(run);
        let reply = fallback;

        if (config) {
          try {
            reply = (await ai.summarizeRun(config, state)).reply;
          } catch (error) {
            reply = `${fallback}\n\n(AI summary unavailable: ${error.message})`;
          }

          await auditEntry(store, { kind: "ai", message: "Security test summarized by AI" });
        }

        return res.json({
          intent,
          reply,
          run,
          snapshot: state,
          recommendations: assistant.recommendationsFor(state),
          ai: { available: Boolean(config), disclaimer: ai.DISCLAIMER }
        });
      }

      const state = await gatherAssistantState();
      const fallback =
        intent === "threats"
          ? assistant.threatsAnswer(state)
          : assistant.statusAnswer(state);
      let reply = fallback;
      let aiError = null;

      if (config) {
        try {
          reply = (
            await ai.answerQuestion(config, { question: message, state, history })
          ).reply;
        } catch (error) {
          aiError = error.message;
          reply = `${fallback}\n\n(AI answer unavailable: ${error.message})`;
        }

        await auditEntry(store, { kind: "ai", message: "Assistant question answered" });
      } else if (intent === "question") {
        reply =
          "I can report the verified status, list open detections, or run a security test. " +
          "Connect an AI endpoint in Settings for free-form answers.\n\n" +
          fallback;
      }

      return res.json({
        intent,
        reply,
        snapshot: state,
        recommendations: assistant.recommendationsFor(state),
        ai: { available: Boolean(config), error: aiError, disclaimer: ai.DISCLAIMER }
      });
    } catch (error) {
      return sendError(res, next, error);
    }
  });

  app.post("/api/assistant/run-summary", async (req, res, next) => {
    try {
      const config = optionalAiConfig(req.body);
      const state = await gatherAssistantState();
      const summary = assistant.runSummary(state);

      if (!config) {
        return res.json({
          summary,
          ai: { available: false, disclaimer: ai.DISCLAIMER }
        });
      }

      try {
        const result = await ai.summarizeRun(config, state);
        await auditEntry(store, { kind: "ai", message: "Scan results summarized by AI" });

        return res.json({
          summary: result.reply,
          model: result.model,
          ai: { available: true, disclaimer: ai.DISCLAIMER }
        });
      } catch (error) {
        return res.json({
          summary,
          ai: { available: true, error: error.message, disclaimer: ai.DISCLAIMER }
        });
      }
    } catch (error) {
      return sendError(res, next, error);
    }
  });

  app.get("/api/devices", async (_req, res) => {
    const devices = (await store.devices.all()).map(publicDoc);
    res.json({ devices, summary: protectionSummary(devices) });
  });

  // Register another device in the household. Its score stays "Not checked"
  // until that device runs its own native check.
  app.post("/api/devices", async (req, res) => {
    const name = text(req.body?.name, 60);
    const kind = text(req.body?.kind, 20) || "phone";
    const platform = text(req.body?.platform, 20) || "web";
    const source = text(req.body?.source, 20) || "web";

    if (!name) {
      return res.status(400).json({ error: "Provide a device name" });
    }
    if (!DEVICE_KINDS.includes(kind)) {
      return res.status(400).json({
        error: `Kind must be one of: ${DEVICE_KINDS.join(", ")}`
      });
    }
    if (!DEVICE_PLATFORMS.includes(platform)) {
      return res.status(400).json({
        error: `Platform must be one of: ${DEVICE_PLATFORMS.join(", ")}`
      });
    }
    if (!DEVICE_SOURCES.includes(source)) {
      return res.status(400).json({
        error: `Source must be one of: ${DEVICE_SOURCES.join(", ")}`
      });
    }

    const now = new Date().toISOString();
    const device = {
      id: crypto.randomUUID(),
      name,
      kind,
      platform,
      platformLabel: platformLabel(platform),
      source,
      role: "linked",
      model: null,
      score: null,
      grade: "Not checked",
      rulesVersion: null,
      checkedAt: null,
      lastSeen: now,
      createdAt: now,
      checks: [],
      summary: null
    };

    await store.devices.upsert(device);

    await auditEntry(store, {
      kind: "device",
      message: `Linked ${kind} "${name}" (${platformLabel(platform)}) · score not checked`
    });

    const devices = (await store.devices.all()).map(publicDoc);

    return res.status(201).json({
      device,
      summary: protectionSummary(devices),
      note:
        "Linked devices appear in the cross-device score once that device runs its own check."
    });
  });

  app.delete("/api/devices/:id", async (req, res) => {
    const removed = await store.devices.remove(req.params.id);

    if (!removed) {
      return res.status(404).json({ error: "Device not found" });
    }

    await auditEntry(store, {
      kind: "device",
      message: `Removed device ${req.params.id} from the cross-device score`
    });

    const devices = (await store.devices.all()).map(publicDoc);

    return res.json({
      removed: req.params.id,
      devices,
      summary: protectionSummary(devices)
    });
  });

  app.get("/api/events", async (req, res) => {
    const { limit, offset } = paging(req.query, 25, 200);
    const severityFilter = text(req.query.severity, 20);
    const statusFilter = text(req.query.status, 30);
    const typeFilter = text(req.query.type);
    const groupFilter = text(req.query.group);
    const search = text(req.query.q).toLowerCase();
    const sort = text(req.query.sort, 20) || "newest";

    let alerts = await loadAlerts(store);
    const allTotal = alerts.length;
    const facets = {
      types: [...new Set(alerts.map(alert => alert.type))].sort(),
      groups: [...new Set(alerts.map(alert => alert.group))].sort()
    };

    if (severityFilter && severityFilter !== "all") {
      alerts = alerts.filter(alert => alert.severity === severityFilter);
    }
    if (statusFilter && statusFilter !== "all") {
      alerts = alerts.filter(alert => alert.status === statusFilter);
    }
    if (typeFilter && typeFilter !== "all") {
      alerts = alerts.filter(alert => alert.type === typeFilter);
    }
    if (groupFilter && groupFilter !== "all") {
      alerts = alerts.filter(alert => alert.group === groupFilter);
    }
    if (search) {
      alerts = alerts.filter(alert =>
        [alert.id, alert.type, alert.group, alert.source, alert.detail, alert.rule]
          .some(value => String(value || "").toLowerCase().includes(search))
      );
    }

    if (sort === "oldest") {
      alerts.sort((a, b) => Date.parse(a.time || 0) - Date.parse(b.time || 0));
    } else if (sort === "severity") {
      const rank = { HIGH: 0, MEDIUM: 1, LOW: 2 };
      alerts.sort(
        (a, b) =>
          (rank[a.severity] ?? 3) - (rank[b.severity] ?? 3) ||
          Date.parse(b.time || 0) - Date.parse(a.time || 0)
      );
    }

    const total = alerts.length;
    const page = alerts.slice(offset, offset + limit);

    res.json({
      events: page,
      count: page.length,
      total,
      allTotal,
      limit,
      offset,
      facets,
      dataSource: dataSourceLabel(store)
    });
  });

  app.get("/api/events/:id", async (req, res) => {
    const event = await store.events.get(req.params.id);

    if (!event) {
      return res.status(404).json({ error: "Event not found" });
    }

    const [actions, history] = await Promise.all([
      store.actions.all(),
      store.audit.forEvent(event.id)
    ]);

    const action = actions.find(item => item.eventId === event.id);

    return res.json({
      event: detect(publicDoc(event), action),
      history: history.map(publicDoc),
      dataSource: dataSourceLabel(store)
    });
  });

  app.get("/api/activity", async (req, res) => {
    const { limit, offset } = paging(req.query, 50, 200);
    const kind = text(req.query.kind, 20);

    const [activity, total] = await Promise.all([
      store.audit.all(limit, offset, kind || null),
      store.audit.count(kind || null)
    ]);

    res.json({
      activity: activity.map(publicDoc),
      count: activity.length,
      total,
      limit,
      offset
    });
  });

  // Accept events from an approved source. This endpoint does not
  // independently verify that submitted events are genuine.
  app.post("/api/events", async (req, res) => {
    const { id, group, type, source, count, detail } = req.body || {};

    if (
      !id || !group || !type || !source ||
      !Number.isFinite(count) || count < 0
    ) {
      return res.status(400).json({
        error: "Provide id, group, type, source, and a non-negative numeric count"
      });
    }

    const event = {
      id: String(id).slice(0, 200),
      time: new Date().toISOString(),
      group: String(group).slice(0, 120),
      type: String(type).slice(0, 120),
      source: String(source).slice(0, 120),
      count,
      detail: detail ? String(detail).slice(0, 500) : "Event received",
      origin: "api"
    };

    try {
      await store.events.insert(event);
      const alert = detect(event);

      await auditEntry(store, {
        kind: "ingest",
        message: `Ingested ${alert.type} event for ${alert.group} from ${alert.source}`,
        eventId: event.id,
        severity: alert.severity
      });

      return res.status(201).json({ event: alert });
    } catch (error) {
      if (error.code === 11000) {
        return res.status(409).json({ error: "Event ID already exists" });
      }
      throw error;
    }
  });

  // Scan recent macOS logs and persist matching indicators.
  app.post("/api/scan", async (_req, res) => {
    if (process.platform !== "darwin") {
      return res.status(501).json({
        message: "Local log scanning is only available when the server runs on macOS."
      });
    }

    try {
      const { scanMacLogs } = require("./localScanner");
      const result = await scanMacLogs();
      let saved = 0;
      let duplicates = 0;

      for (const finding of result.findings) {
        const event = {
          id: finding.id,
          time: finding.timestamp,
          group: finding.group,
          type: finding.type,
          source: finding.source,
          count: finding.count,
          detail: finding.description,
          origin: "macos-log-scan"
        };

        try {
          await store.events.insert(event);
          saved += 1;

          await auditEntry(store, {
            kind: "detection",
            message: `Detected ${finding.type} on ${finding.group}`,
            eventId: finding.id,
            severity: "LOW"
          });
        } catch (error) {
          if (error.code === 11000) duplicates += 1;
          else throw error;
        }
      }

      await auditEntry(store, {
        kind: "scan",
        message:
          `Scanned the macOS unified log (last ${result.windowMinutes} min): ` +
          `${result.entriesMatched} indicators, ${saved} new events`
      });

      return res.json({
        message: "Local macOS log scan completed.",
        scanner: "macOS Unified Log",
        windowMinutes: result.windowMinutes,
        indicatorsMatched: result.entriesMatched,
        newEventsSaved: saved,
        duplicatesSkipped: duplicates,
        findings: result.findings,
        note: "Log phrase matches are indicators for review, not proof of an attack."
      });
    } catch (error) {
      console.error("Local scan failed:", error.message);
      return res.status(500).json({
        message: "Local scan failed. Check scanner permissions and log output.",
        error: error.message
      });
    }
  });

  app.post("/api/alerts/:id/action", async (req, res) => {
    const { action } = req.body || {};

    if (action === "Contain") {
      return res.status(400).json({
        error:
          "Containment is not available for queued events: it only changed a label and never " +
          "touched a device. Use Investigate or Reopen."
      });
    }

    if (!ACTIONS.includes(action)) {
      return res.status(400).json({
        error: `Action must be one of: ${ACTIONS.join(", ")}`
      });
    }

    const event = await store.events.get(req.params.id);

    if (!event) {
      return res.status(404).json({ error: "Event not found" });
    }

    const status = action === "Investigate" ? "Under review" : "Open";

    const actionRecord = {
      eventId: event.id,
      action,
      status,
      actor: "Analyst (local)",
      time: new Date().toISOString()
    };

    await store.actions.upsert(actionRecord);

    const alert = detect(publicDoc(event), actionRecord);

    await auditEntry(store, {
      kind: "action",
      message: `${action} · ${event.type} · ${event.group} (status: ${status})`,
      eventId: event.id,
      severity: alert.severity,
      status
    });

    return res.json({
      event: alert,
      note: status === "Open"
        ? "Event reopened for review."
        : "Action history saved. This only records a review decision; it did not change any device or account."
    });
  });

  app.delete("/api/events", async (_req, res) => {
    await scanner.reset();

    const [deletedEvents, deletedActions, deletedAudit, deletedDevices] =
      await Promise.all([
        store.events.clear(),
        store.actions.clear(),
        store.audit.clear(),
        store.devices.clear()
      ]);

    await auditEntry(store, {
      kind: "admin",
      message:
        `Cleared all data (${deletedEvents} events, ` +
        `${deletedActions} actions, ${deletedDevices} devices, ` +
        `${deletedAudit} history entries)`
    });

    res.json({
      message: "Events, actions, devices, scans, quarantined files, protection settings, and audit history cleared",
      total: 0,
      deletedEvents,
      deletedActions,
      deletedDevices,
      deletedAudit
    });
  });

  app.use("/api", (_req, res) => {
    res.status(404).json({ error: "API route not found" });
  });

  const flutterDir = path.join(__dirname, "..", "flutter_app", "build", "web");
  const flutterBuilt = fs.existsSync(path.join(flutterDir, "index.html"));

  // CanvasKit compiles WebAssembly, so the renderer needs 'wasm-unsafe-eval'. The app connects to a
  // server the operator chooses, which may be plain HTTP on a LAN, so connect-src stays open.
  const flutterCsp = [
    "default-src 'self'",
    "script-src 'self' 'wasm-unsafe-eval'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob:",
    "font-src 'self' https://fonts.gstatic.com",
    "connect-src 'self' http: https:",
    "worker-src 'self' blob:",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'"
  ].join("; ");

  app.use("/app", (_req, res, next) => {
    res.setHeader("Content-Security-Policy", flutterCsp);
    next();
  });

  app.get(["/app", "/app/*"], (req, res, next) => {
    if (flutterBuilt) return next();
    return res.status(503).type("text/plain").send(
      "The Flutter app has not been built yet. Run `npm run flutter:web`, then restart the server."
    );
  });

  if (flutterBuilt) {
    app.use(
      "/app",
      express.static(flutterDir, {
        setHeaders(res, filePath) {
          if (filePath.endsWith(".html") || filePath.endsWith(".js")) {
            res.setHeader("Cache-Control", "no-cache");
          }
        }
      })
    );

    app.get(["/app", "/app/*"], (_req, res) => {
      res.sendFile(path.join(flutterDir, "index.html"));
    });
  }

  app.use(
    express.static(PUBLIC_DIR, { setHeaders: setStaticHeaders })
  );

  app.get("*", (_req, res) => {
    res.setHeader("Cache-Control", "no-cache");
    res.sendFile(path.join(PUBLIC_DIR, "index.html"));
  });

  app.use((err, _req, res, _next) => {
    if (res.headersSent) return;

    if (err.type === "entity.parse.failed") {
      return res.status(400).json({ error: "Request body must be valid JSON" });
    }

    console.error("Request failed:", err.message);
    return res.status(500).json({ error: "Internal server error" });
  });

  return app;
}

async function start(options = {}) {
  const dataDir =
    options.dataDir ||
    process.env.CAMPUSSHIELD_DATA_DIR ||
    path.join(__dirname, "..", "data");

  const store = await createStore({
    mongoUri: process.env.MONGODB_URI,
    dataDir,
    onFallback: error =>
      console.warn(`MongoDB unavailable (${error.message}). Using the local JSON store instead.`)
  });

  const app = createApp({ store, dataDir, localAppToken: options.localAppToken || "" });
  const port = options.port ?? Number(process.env.PORT || 3000);

  const server = await new Promise((resolve, reject) => {
    const instance = app.listen(port, options.host, () => resolve(instance));
    instance.on("error", reject);
  });

  server.on("close", () => {
    app.locals.scanner?.close();
    app.locals.shield?.close();
    app.locals.usb?.close();
    app.locals.web?.close();
    app.locals.network?.close();
  });

  const actualPort = server.address().port;

  if (!options.quiet) {
    console.log(`CampusShield running at http://localhost:${actualPort}`);
    console.log(
      `Storage: ${storageLabel(store)}${store.location ? ` (${store.location})` : ""}`
    );
    console.log(
      deviceAuditAvailable()
        ? `Device posture checks: available on ${platformLabel(process.platform)}`
        : `Device posture checks: unavailable on ${platformLabel(process.platform)}`
    );
    console.log(
      process.platform === "darwin"
        ? "Local macOS log scanning: available"
        : "Local macOS log scanning: unavailable on this platform"
    );
    console.log("No sample events are loaded. No live SIEM is connected.");
  }

  return { app, server, store, port: actualPort };
}

if (require.main === module) {
  start()
    .then(({ server, store }) => {
      const shutdown = async () => {
        server.close();
        await store.close();
        process.exit(0);
      };

      process.on("SIGINT", shutdown);
      process.on("SIGTERM", shutdown);
    })
    .catch(error => {
      console.error("CampusShield startup failed:", error.message);
      process.exit(1);
    });
}

module.exports = { createApp, start, detect };
