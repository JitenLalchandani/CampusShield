"use strict";

// HTTP routes for the full-device scan and consent-based clean-up. Reading needs a normal sign-in or
// token. Starting a scan or changing anything needs the owner, the admin token, or the local desktop
// app, and passes the same Origin check as the ransomware shield.

const { createGuards } = require("../shield/routes");
const { normalizeDeviceType, typeForPlatform } = require("../device/profile");

const MAX_STREAMS = 10;

function registerFullScanRoutes(app, { fullScan, isAllowedOrigin }) {
  const { requireMutation, handle } = createGuards(isAllowedOrigin);

  const deviceFor = req => normalizeDeviceType(req.body?.deviceType) || normalizeDeviceType(req.query?.deviceType) || normalizeDeviceType(req.user?.deviceType) || typeForPlatform(process.platform);

  app.get("/api/fullscan", handle(async (req, res) => res.json(await fullScan.status(deviceFor(req)))));

  app.get("/api/fullscan/progress", handle(async (_req, res) => res.json(fullScan.progress())));

  app.get("/api/fullscan/history", handle(async (req, res) => res.json({ scans: await fullScan.history(req.query.limit) })));

  app.get("/api/fullscan/result", handle(async (req, res) => {
    const id = typeof req.query.id === "string" ? req.query.id.slice(0, 80) : "";
    const result = id ? await fullScan.resultById(id) : await fullScan.lastResult();
    if (!result) return res.status(404).json({ error: "No device scan has finished yet." });
    return res.json(result);
  }));

  // A phone sends the audit it ran on itself. Members may do this for their own devices; read-only
  // viewer tokens may not.
  app.post("/api/mobilescan", handle(async (req, res) => {
    const caller = requireMutation(req, { allowMember: true });
    const saved = await fullScan.submitMobile(req.body, { callerKey: caller.key, callerLabel: caller.label });
    res.status(saved.duplicate ? 200 : 201).json(saved);
  }));

  app.post("/api/fullscan/start", handle(async (req, res) => {
    requireMutation(req);
    const progress = fullScan.start({ mode: req.body?.mode || "quick", deviceType: deviceFor(req), customRoots: req.body?.customRoots });
    res.status(202).json(progress);
  }));

  const cancel = handle(async (req, res) => {
    requireMutation(req);
    res.json(fullScan.cancel());
  });
  app.post("/api/fullscan/cancel", cancel);
  app.post("/api/scan/cancel", cancel);

  // Live progress as server-sent events. A new event is sent each time the scan moves on, plus a
  // comment every 15 seconds so proxies keep the connection open. The page reads it with fetch, because
  // EventSource cannot send the sign-in header.
  let streams = 0;

  app.get("/api/fullscan/events", handle(async (req, res) => {
    if (streams >= MAX_STREAMS) return res.status(429).json({ error: "Too many live progress streams are open." });

    streams += 1;
    res.status(200);
    res.setHeader("Content-Type", "text/event-stream; charset=utf-8");
    res.setHeader("Cache-Control", "no-cache, no-transform");
    res.setHeader("Connection", "keep-alive");
    res.setHeader("X-Accel-Buffering", "no");
    res.flushHeaders?.();

    const send = progress => {
      const done = ["complete", "cancelled", "failed"].includes(progress.status);
      res.write(`event: ${done ? "done" : "progress"}\ndata: ${JSON.stringify(progress)}\n\n`);
    };

    send(fullScan.progress());
    const unsubscribe = fullScan.subscribe(send);
    const beat = setInterval(() => res.write(": keep-alive\n\n"), 15000);
    beat.unref?.();

    req.on("close", () => {
      clearInterval(beat);
      unsubscribe();
      streams -= 1;
    });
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
