"use strict";

// Network & firewall monitor. It reads the computer's socket table, firewall state and DNS settings
// with a short fixed list of read-only commands, and turns what it finds into explainable alerts.
// It never connects to anything, never looks inside traffic, never resolves names, and never changes
// a setting on the computer. Scans are manual unless the person picks a timer.

const crypto = require("node:crypto");

const config = require("./config");
const { analyze, SEVERITY_RANK } = require("./detect");
const { collectNetworkPosture } = require("../networkAudit");
const { httpError } = require("../shield/config");

const EVENT_LIMIT = 200;
const STATUS_ALERTS = 50;
const SCAN_WINDOW_MS = 10 * 60 * 1000;
const MAX_SCANS = 5;

const LIMITS = Object.freeze([
  "Only listening sockets and established connections are read. Traffic itself is never inspected.",
  "Addresses are shown as numbers. No names are looked up, so nothing is sent out to resolve them.",
  "An alert is a reason to look, not proof of an attack. Remote desktop, file sharing and busy browsers can be legitimate.",
  "Sockets owned by other users can be hidden unless the server runs with higher privileges.",
  "The firewall and DNS settings are read, never changed. Some systems only report the firewall to an administrator.",
  "Only the program name, the remote address and port, and the port of a local service are saved with an alert. Nothing from inside a connection is kept."
]);

const iso = ms => new Date(ms).toISOString();

function summarizeExposure(exposure) {
  if (!exposure) return null;
  return {
    supported: Boolean(exposure.supported),
    total: exposure.total || 0,
    networkBound: exposure.networkBound || 0,
    loopbackOnly: exposure.loopbackOnly || 0,
    riskyCount: exposure.riskyCount || 0,
    notes: exposure.notes || [],
    error: exposure.error || null
  };
}

function summarizeConnections(connections) {
  if (!connections) return null;
  const list = connections.connections || [];
  return {
    supported: Boolean(connections.supported),
    total: list.length,
    internet: list.filter(connection => connection.remoteScope === "public").length,
    error: connections.error || null
  };
}

function createNetworkService({
  store,
  collect = collectNetworkPosture,
  now = Date.now,
  audit = async () => {},
  onChange = () => {},
  timers = { set: setInterval, clear: clearInterval }
}) {
  let settings = null;
  let lastScan = null;
  let alertSummary = { open: 0, active: 0, top: null };
  let scanning = false;
  let timer = null;
  let queue = Promise.resolve();
  let closed = false;

  const attempts = new Map();

  function enqueue(task) {
    const run = queue.then(task);
    queue = run.catch(() => {});
    return run;
  }

  async function record(entry) {
    try {
      await audit({ kind: "network", ...entry });
    } catch {
      // An audit failure must not hide a result that was already produced.
    }
  }

  async function refreshSummary() {
    const events = await store.networkEvents.all(EVENT_LIMIT);
    const open = events.filter(event => event.status === "open");
    const active = open.filter(event => event.active);
    const top = active.reduce((best, event) => (!best || SEVERITY_RANK[event.severity] > SEVERITY_RANK[best] ? event.severity : best), null);
    alertSummary = { open: open.length, active: active.length, top };
  }

  async function saveSettings(next) {
    await store.settings.save({ networkMonitor: next });
    settings = next;
  }

  function schedule() {
    if (timer) timers.clear(timer);
    timer = null;

    if (closed || !settings?.enabled || !settings.intervalMinutes) return;

    timer = timers.set(() => {
      scan({ internal: true, callerLabel: "the timer" }).catch(() => {});
    }, settings.intervalMinutes * 60 * 1000);
    timer.unref?.();
  }

  const ready = (async () => {
    const stored = await store.settings.get();
    settings = config.normalizeStored(stored.networkMonitor);
    await refreshSummary();
    schedule();
  })().catch(error => {
    settings = settings || config.defaultSettings();
    lastScan = { at: null, error: `Network monitor could not start: ${error.message}` };
  });

  function limit(callerKey) {
    const cutoff = now() - SCAN_WINDOW_MS;
    const recent = (attempts.get(callerKey) || []).filter(time => time > cutoff);

    if (recent.length >= MAX_SCANS) {
      attempts.set(callerKey, recent);
      throw httpError("Too many scans in ten minutes. Wait a while and try again.", 429);
    }

    recent.push(now());
    attempts.set(callerKey, recent);
  }

  // Opens, refreshes and clears alerts for one scan. A dismissed alert stays dismissed.
  async function reconcile(findings) {
    const events = await store.networkEvents.all(EVENT_LIMIT);
    const byFingerprint = new Map(events.map(event => [event.fingerprint, event]));
    const current = new Set(findings.map(finding => finding.fingerprint));
    const stamp = iso(now());
    let opened = 0;

    for (const finding of findings) {
      const existing = byFingerprint.get(finding.fingerprint);

      if (existing) {
        await store.networkEvents.upsert({ ...existing, ...finding, id: existing.id, status: existing.status, active: true, count: existing.count + 1, lastSeen: stamp, updatedAt: stamp });
        continue;
      }

      opened += 1;
      await store.networkEvents.upsert({ ...finding, id: crypto.randomUUID(), status: "open", active: true, count: 1, startedAt: stamp, firstSeen: stamp, lastSeen: stamp, updatedAt: stamp });
    }

    // An open alert whose cause was not seen this time is kept, but marked as no longer seen.
    for (const event of events) {
      if (event.status === "open" && event.active && !current.has(event.fingerprint)) {
        await store.networkEvents.upsert({ ...event, active: false, updatedAt: stamp });
      }
    }

    await store.networkEvents.prune(EVENT_LIMIT);
    await refreshSummary();
    return opened;
  }

  async function scan({ callerKey = "anonymous", callerLabel = "", internal = false } = {}) {
    await ready;
    if (!internal) limit(callerKey);
    if (scanning) throw httpError("A scan is already running. Try again in a moment.", 409);

    scanning = true;

    try {
      const snapshot = await collect();
      const persisted = settings.enabled;
      const findings = analyze(snapshot, settings);

      lastScan = {
        at: iso(now()),
        persisted,
        exposure: summarizeExposure(snapshot.exposure),
        connections: summarizeConnections(snapshot.connections),
        firewall: snapshot.firewall || null,
        dns: snapshot.dns ? { known: snapshot.dns.known, servers: snapshot.dns.servers, error: snapshot.dns.error } : null,
        findings: findings.length
      };

      let opened = 0;

      if (persisted) {
        opened = await enqueue(() => reconcile(findings));
        if (opened) {
          await record({ message: `Network monitor opened ${opened} alert${opened === 1 ? "" : "s"}${callerLabel ? ` (scan by ${callerLabel})` : ""}.`, severity: "MEDIUM", status: "open" });
        }
        await onChange();
      }

      return { scannedAt: lastScan.at, persisted, opened, findings, lastScan };
    } finally {
      scanning = false;
    }
  }

  async function status() {
    await ready;
    const events = (await store.networkEvents.all(EVENT_LIMIT)).slice(0, STATUS_ALERTS);

    return {
      enabled: settings.enabled,
      settings: { ...settings, ignoredProcesses: [...settings.ignoredProcesses] },
      bounds: { burstThreshold: config.BURST_BOUNDS, intervalMinutes: config.INTERVAL_BOUNDS, maxIgnored: config.MAX_IGNORED },
      scanning,
      lastScan,
      alerts: events,
      openAlerts: alertSummary.active,
      limits: LIMITS,
      notChecked: lastScan
        ? [
            ...(lastScan.exposure?.supported === false ? [`Listening sockets: ${lastScan.exposure.error || "could not be read"}.`] : []),
            ...(lastScan.connections?.supported === false ? [`Connections: ${lastScan.connections.error || "could not be read"}.`] : []),
            ...(lastScan.firewall?.known === false ? [lastScan.firewall.detail] : []),
            ...(lastScan.dns?.known === false ? [lastScan.dns.error] : [])
          ]
        : ["Nothing has been scanned since the server started."]
    };
  }

  async function dismiss(id, { callerLabel = "" } = {}) {
    await ready;

    return enqueue(async () => {
      const event = await store.networkEvents.get(id);
      if (!event) throw httpError("Network alert not found.", 404);
      if (event.status === "dismissed") return { alert: event };

      const saved = { ...event, status: "dismissed", dismissedAt: iso(now()), updatedAt: iso(now()) };
      await store.networkEvents.upsert(saved);
      await refreshSummary();
      await record({ message: `Network alert "${event.title}" dismissed${callerLabel ? ` by ${callerLabel}` : ""}.`, severity: null, status: "dismissed" });
      await onChange();
      return { alert: saved };
    });
  }

  async function updateSettings(patch, { callerLabel = "" } = {}) {
    await ready;

    return enqueue(async () => {
      const next = config.applySettingsPatch(settings, patch);
      const before = settings;
      await saveSettings(next);
      schedule();

      if (next.enabled !== before.enabled) {
        await record({ message: next.enabled ? `Network monitor turned on${callerLabel ? ` by ${callerLabel}` : ""}.` : "Network monitor turned off.", severity: null });
        await onChange();
      }

      return status();
    });
  }

  function postureCheck() {
    const base = { id: "network-monitor", title: "Network & firewall monitor", severity: "low" };

    if (!settings) return { ...base, status: "unknown", detail: "The network monitor state has not loaded yet.", recommendation: "Run the check again." };

    if (!settings.enabled) {
      return { ...base, status: "warn", detail: "The network monitor is not turned on, so exposed services and suspicious connections are not tracked.", recommendation: "Turn on the network monitor in Network." };
    }

    if (alertSummary.active > 0) {
      const high = alertSummary.top === "high";
      return {
        ...base,
        severity: high ? "high" : alertSummary.top === "medium" ? "medium" : "low",
        status: alertSummary.top === "low" ? "warn" : "fail",
        detail: `${alertSummary.active} open network alert${alertSummary.active === 1 ? "" : "s"} still seen at the last scan.`,
        recommendation: "Review the alerts in Network, then dismiss the ones you recognise."
      };
    }

    return { ...base, status: "pass", detail: "The network monitor is on and no open alert is still being seen.", recommendation: "No action needed." };
  }

  function close() {
    closed = true;
    if (timer) timers.clear(timer);
    timer = null;
  }

  return { ready, status, scan, dismiss, updateSettings, postureCheck, close, isClosed: () => closed };
}

module.exports = { createNetworkService, LIMITS, MAX_SCANS };
