"use strict";

// HTTP routes for the full-device scan and consent-based clean-up. Reading needs a normal sign-in or
// token. Starting a scan or changing anything needs the owner, the admin token, or the local desktop
// app, and passes the same Origin check as the ransomware shield.

const { createGuards } = require("../shield/routes");
const { normalizeDeviceType, typeForPlatform } = require("../device/profile");

function registerFullScanRoutes(app, { fullScan, isAllowedOrigin }) {
  const { requireMutation, handle } = createGuards(isAllowedOrigin);

  const deviceFor = req => normalizeDeviceType(req.body?.deviceType) || normalizeDeviceType(req.query?.deviceType) || normalizeDeviceType(req.user?.deviceType) || typeForPlatform(process.platform);

  app.get("/api/fullscan", handle(async (req, res) => res.json(fullScan.status(deviceFor(req)))));

  app.get("/api/fullscan/progress", handle(async (_req, res) => res.json(fullScan.progress())));

  app.get("/api/fullscan/result", handle(async (_req, res) => {
    const result = fullScan.lastResult();
    if (!result) return res.status(404).json({ error: "No device scan has finished yet." });
    return res.json(result);
  }));

  app.post("/api/fullscan/start", handle(async (req, res) => {
    requireMutation(req);
    const progress = fullScan.start({ mode: req.body?.mode || "quick", deviceType: deviceFor(req), customRoots: req.body?.customRoots });
    res.status(202).json(progress);
  }));

  app.post("/api/fullscan/cancel", handle(async (req, res) => {
    requireMutation(req);
    res.json(fullScan.cancel());
  }));

  app.get("/api/fullscan/quarantine", handle(async (_req, res) => res.json({ entries: await fullScan.listQuarantine() })));

  app.post("/api/remediate", handle(async (req, res) => {
    const caller = requireMutation(req);
    const body = req.body || {};

    if (body.action === "restore" || body.action === "permanent_delete") {
      return res.json(await fullScan.manageQuarantine({ confirmed: body.confirmed, quarantineIds: body.quarantineIds, action: body.action, caller: caller.label }));
    }

    return res.json(await fullScan.remediate({ confirmed: body.confirmed, findingIds: body.findingIds, action: body.action, terminateRunning: body.terminateRunning === true, caller: caller.label }));
  }));

  app.get("/api/remediate/audit", handle(async (req, res) => {
    const limit = Math.min(Math.max(Number(req.query.limit) || 100, 1), 500);
    res.json({ entries: await fullScan.auditLog(limit), chain: await fullScan.verifyAudit() });
  }));
}

module.exports = { registerFullScanRoutes };
