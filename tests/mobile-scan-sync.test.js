"use strict";

// POST /api/mobilescan: a phone sends the audit it ran on itself. Covers who may send it, strict
// validation, what the server keeps (nothing that can change this computer), and the 50-scan history in
// both the JSON store and MongoDB.

const assert = require("node:assert/strict");
const { EventEmitter } = require("node:events");
const fs = require("node:fs/promises");
const Module = require("node:module");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const { createStore } = require("../src/store");
const { registerFullScanRoutes } = require("../src/fullscan/routes");
const { createFullScanService } = require("../src/fullscan/service");
const { validateMobileScan } = require("../src/fullscan/mobileScan");

async function tempDir(run) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "cs-mobile-sync-"));

  try {
    return await run(dir);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
}

function fakeMongo() {
  const collections = new Map();
  const matches = (doc, filter) =>
    Object.entries(filter).every(([key, want]) => (want && typeof want === "object" && "$in" in want ? want.$in.includes(doc[key]) : doc[key] === want));

  class Collection {
    constructor() { this.docs = []; }
    async createIndex() {}
    find(filter = {}) {
      let rows = this.docs.filter(doc => matches(doc, filter));
      const cursor = {
        sort: spec => { const [[key, dir]] = Object.entries(spec); rows = rows.slice().sort((a, b) => (Date.parse(b[key] || 0) - Date.parse(a[key] || 0)) * (dir === -1 ? 1 : -1)); return cursor; },
        skip: n => { rows = rows.slice(n); return cursor; },
        limit: n => { rows = rows.slice(0, n); return cursor; },
        toArray: async () => rows.map(({ _id, ...rest }) => JSON.parse(JSON.stringify(rest)))
      };
      return cursor;
    }
    async findOne(filter) {
      const doc = this.docs.find(item => matches(item, filter));
      if (!doc) return null;
      const copy = JSON.parse(JSON.stringify(doc));
      delete copy._id;
      return copy;
    }
    async updateOne(filter, update, options = {}) {
      let doc = this.docs.find(item => matches(item, filter));
      if (!doc && options.upsert) this.docs.push((doc = { ...filter }));
      if (doc) Object.assign(doc, JSON.parse(JSON.stringify(update.$set || {})));
    }
    async deleteMany(filter = {}) {
      const before = this.docs.length;
      this.docs = this.docs.filter(doc => !matches(doc, filter));
      return { deletedCount: before - this.docs.length };
    }
    async deleteOne(filter) { return this.deleteMany(filter); }
    async countDocuments() { return this.docs.length; }
  }

  class MongoClient {
    async connect() {}
    async close() {}
    db() { return { collection: name => collections.get(name) || collections.set(name, new Collection()).get(name) }; }
  }

  return { MongoClient };
}

async function withFakeMongo(run) {
  const original = Module._load;
  const fake = fakeMongo();
  Module._load = function patched(request, ...rest) {
    return request === "mongodb" ? fake : original.call(this, request, ...rest);
  };

  try {
    return await run(await createStore({ mongoUri: "mongodb://fake/test", dataDir: "unused" }));
  } finally {
    Module._load = original;
  }
}

function fakeApp() {
  const routes = new Map();
  const add = method => (route, ...handlers) => routes.set(`${method} ${route}`, handlers[handlers.length - 1]);

  return {
    get: add("GET"),
    post: add("POST"),
    async call(method, route, { body, query = {}, apiRole, localApp, session, user, origin, address = "127.0.0.1" } = {}) {
      const handler = routes.get(`${method} ${route}`);
      assert.ok(handler, `route ${method} ${route} is registered`);
      const headers = { host: "127.0.0.1:3000", ...(origin ? { origin } : {}) };
      const req = Object.assign(new EventEmitter(), { body, query, headers, apiRole, localApp, session, user, params: {}, socket: { remoteAddress: address } });
      const out = { status: 200, body: null };
      const res = {
        setHeader() {},
        flushHeaders() {},
        write() {},
        status(code) { out.status = code; return res; },
        json(payload) { out.body = payload; return res; }
      };
      await handler(req, res, error => { throw error; });
      return out;
    }
  };
}

function build(dataDir, store) {
  const audit = [];
  const service = createFullScanService({ scanner: {}, store, dataDir, platform: "linux", audit: async entry => audit.push(entry) });
  const app = fakeApp();
  registerFullScanRoutes(app, { fullScan: service, isAllowedOrigin: () => false });
  return { service, app, audit };
}

const member = { apiRole: "member", session: { id: "member-1" }, user: { username: "asha" } };
const owner = { apiRole: "admin", session: { id: "owner-1" }, user: { username: "owner" } };

const payload = (extra = {}) => ({
  id: "mobile-1760000000000",
  mode: "mobile_audit",
  deviceType: "android",
  startedAt: "2026-12-08T10:00:00.000Z",
  finishedAt: "2026-12-08T10:00:02.000Z",
  overallStatus: "at_risk",
  score: 80,
  openCount: 1,
  findingsCount: 1,
  findings: [
    {
      id: "mobile-dev-mode",
      category: "settings",
      severity: "medium",
      title: "Developer mode is on",
      reason: "USB debugging lets a connected computer read this phone.",
      evidence: "isDevelopmentModeEnable == true",
      steps: ["Turn off developer options."],
      allowedActions: [],
      dismissed: false,
      resolved: null
    }
  ],
  notChecked: [{ id: "mobile-os-patch", title: "OS patch level", reason: "Not exposed on this device." }],
  coverage: { roots: ["device_integrity"], filesScanned: 3, permissionSkipped: 0, protectedSkipped: 0, truncated: false, stopReason: null },
  cancelled: false,
  findingsTruncated: false,
  ...extra
});

const hour = n => new Date(Date.UTC(2026, 11, 1, n)).toISOString();

// ---- who may send ------------------------------------------------------------------------------

test("members, owners and the desktop app may send a phone scan; read-only viewers and strangers may not", async () => {
  await tempDir(async dataDir => {
    const { app } = build(dataDir, await createStore({ dataDir }));

    const viewer = await app.call("POST", "/api/mobilescan", { body: payload(), apiRole: "viewer" });
    assert.equal(viewer.status, 403);
    assert.match(viewer.body.error, /owner or the admin token/);

    const stranger = await app.call("POST", "/api/mobilescan", { body: payload(), address: "203.0.113.9" });
    assert.equal(stranger.status, 403);

    const badOrigin = await app.call("POST", "/api/mobilescan", { body: payload(), ...member, origin: "https://evil.example" });
    assert.equal(badOrigin.status, 403);

    assert.equal((await app.call("GET", "/api/fullscan/history")).body.scans.length, 0, "refused requests save nothing");

    assert.equal((await app.call("POST", "/api/mobilescan", { body: payload({ id: "a" }), ...member })).status, 201);
    assert.equal((await app.call("POST", "/api/mobilescan", { body: payload({ id: "b" }), ...owner })).status, 201);
    assert.equal((await app.call("POST", "/api/mobilescan", { body: payload({ id: "c" }), localApp: true })).status, 201);
  });
});

test("a signed-in caller is limited to 10 phone scans in ten minutes", async () => {
  await tempDir(async dataDir => {
    const { app } = build(dataDir, await createStore({ dataDir }));

    for (let i = 0; i < 10; i += 1) {
      assert.equal((await app.call("POST", "/api/mobilescan", { body: payload({ id: `r${i}` }), ...member })).status, 201);
    }

    const blocked = await app.call("POST", "/api/mobilescan", { body: payload({ id: "r10" }), ...member });
    assert.equal(blocked.status, 429);
    assert.equal((await app.call("POST", "/api/mobilescan", { body: payload({ id: "r11" }), ...owner })).status, 201, "another caller is unaffected");
  });
});

// ---- validation --------------------------------------------------------------------------------

test("the payload is checked strictly and nothing invalid is saved", async () => {
  await tempDir(async dataDir => {
    const { app } = build(dataDir, await createStore({ dataDir }));
    const finding = extra => ({ ...payload().findings[0], ...extra });

    const bad = {
      "wrong mode": { mode: "quick" },
      "no mode": { mode: undefined },
      "desktop device": { deviceType: "windows" },
      "no device": { deviceType: undefined },
      "unknown status": { overallStatus: "fine" },
      "score too high": { score: 101 },
      "score fraction": { score: 80.5 },
      "score text": { score: "80" },
      "missing score": { score: null },
      "unverified with score": { overallStatus: "unverified", score: 50 },
      "findings not a list": { findings: "none" },
      "too many findings": { findings: Array.from({ length: 101 }, () => finding()) },
      "bad severity": { findings: [finding({ severity: "scary" })] },
      "no title": { findings: [finding({ title: "" })] },
      "title too long": { findings: [finding({ title: "x".repeat(201) })] },
      "bad category": { findings: [finding({ category: "../etc" })] },
      "safe with a critical finding": { overallStatus: "safe", score: 100, findings: [finding({ severity: "critical" })] },
      "unknown field": { targetPath: "/etc/hosts" },
      "cancelled": { cancelled: true },
      "bad date": { startedAt: "yesterday" },
      "ends before it starts": { finishedAt: "2026-12-08T09:00:00.000Z" },
      "future": { startedAt: "2999-01-01T00:00:00.000Z", finishedAt: "2999-01-01T00:00:01.000Z" },
      "bad notChecked": { notChecked: [{ id: "x" }] },
      "bad coverage": { coverage: { filesScanned: -1 } }
    };

    for (const [name, extra] of Object.entries(bad)) {
      const response = await app.call("POST", "/api/mobilescan", { body: payload(extra), ...member });
      assert.equal(response.status, 400, name);
      assert.ok(response.body.error, name);
    }

    for (const body of [null, [], "scan", 5]) {
      assert.equal((await app.call("POST", "/api/mobilescan", { body, ...member })).status, 400);
    }

    assert.equal((await app.call("GET", "/api/fullscan/history")).body.scans.length, 0);
  });
});

test("a valid unverified scan and a clean safe scan are accepted", () => {
  const unverified = validateMobileScan(payload({ overallStatus: "unverified", score: null }));
  assert.equal(unverified.score, null);

  const safe = validateMobileScan(payload({ overallStatus: "safe", score: 100, findings: [], openCount: 0, findingsCount: 0 }));
  assert.equal(safe.overallStatus, "safe");
});

// ---- what is kept ------------------------------------------------------------------------------

test("the server assigns its own ids and a phone can never attach an action that changes this computer", async () => {
  await tempDir(async dataDir => {
    const { service, app, audit } = build(dataDir, await createStore({ dataDir }));
    const hostile = payload({
      id: "f06df2e5-87c5-4225-9aef-1ae24b777e1b",
      findings: [{ ...payload().findings[0], targetPath: "/etc/passwd", pid: 1, exe: "/bin/sh", sha256: "ab", allowedActions: ["delete", "quarantine", "kill_process"], resolved: "deleted" }]
    });

    const response = await app.call("POST", "/api/mobilescan", { body: hostile, ...member });
    assert.equal(response.status, 201);

    const saved = response.body.scan;
    assert.match(saved.id, /^[0-9a-f-]{36}$/);
    assert.notEqual(saved.id, hostile.id);
    assert.equal(saved.scanId, saved.id);
    assert.equal(saved.mode, "mobile_audit");
    assert.equal(saved.cancelled, false);
    assert.equal(saved.openCount, 1);

    const [finding] = saved.findings;
    assert.equal(finding.targetPath, null);
    assert.equal(finding.pid, null);
    assert.equal(finding.sha256, null);
    assert.deepEqual(finding.allowedActions, []);
    assert.equal(finding.resolved, null);
    assert.match(finding.id, /^[0-9a-f]{8}-1$/);

    const attempt = await service.remediate({ confirmed: true, findingIds: [finding.id], action: "delete" });
    assert.equal(attempt.results[0].ok, false);
    assert.equal(attempt.results[0].code, "not_allowed");

    assert.ok(audit.some(entry => /Phone audit saved \(android\)/.test(entry.message)));
    assert.ok(!JSON.stringify(response.body).includes("asha from"), "the caller's address is not stored");
  });
});

test("sending the same scan again returns the saved one instead of a copy", async () => {
  await tempDir(async dataDir => {
    const { app } = build(dataDir, await createStore({ dataDir }));

    const first = await app.call("POST", "/api/mobilescan", { body: payload({ id: "retry-1" }), ...member });
    const again = await app.call("POST", "/api/mobilescan", { body: payload({ id: "retry-1" }), ...member });

    assert.equal(first.status, 201);
    assert.equal(again.status, 200);
    assert.equal(again.body.duplicate, true);
    assert.equal(again.body.scan.id, first.body.scan.id);
    assert.equal((await app.call("GET", "/api/fullscan/history")).body.scans.length, 1);
  });
});

test("a phone audit is not mistaken for a scan of this computer", async () => {
  await tempDir(async dataDir => {
    const { service, app } = build(dataDir, await createStore({ dataDir }));
    await app.call("POST", "/api/mobilescan", { body: payload(), ...member });

    assert.equal(await service.lastResult(), null);
    assert.equal((await app.call("GET", "/api/fullscan/result")).status, 404);
  });
});

// ---- the 50-scan history, JSON store and MongoDB ----------------------------------------------

async function historyScenario(store, dataDir) {
  const { service, app } = build(dataDir, store);
  const ids = [];

  for (let i = 0; i < 55; i += 1) {
    const response = await service.submitMobile(
      payload({ id: `p${i}`, startedAt: hour(i), finishedAt: new Date(Date.parse(hour(i)) + 1000).toISOString() }),
      { callerKey: `caller-${i}` }
    );
    ids.push(response.scan.id);
  }

  const history = (await app.call("GET", "/api/fullscan/history")).body.scans;
  const newest = (await app.call("GET", "/api/fullscan/result", { query: { id: ids[54] } })).body;
  const trimmed = (await app.call("GET", "/api/fullscan/result", { query: { id: ids[0] } })).status;

  return {
    count: history.length,
    newestFirst: history[0].id === ids[54] && history.at(-1).id === ids[5],
    noFindings: history.every(item => !("findings" in item) && item.findingsCount === 1),
    hasMongoId: history.some(item => "_id" in item),
    resultFindings: newest.findings.length,
    resultTitle: newest.findings[0].title,
    oldestGone: trimmed
  };
}

test("history keeps the newest 50 phone scans and serves each by id", async () => {
  await tempDir(async dataDir => {
    const json = await historyScenario(await createStore({ dataDir }), dataDir);

    assert.equal(json.count, 50);
    assert.equal(json.newestFirst, true);
    assert.equal(json.noFindings, true);
    assert.equal(json.resultFindings, 1);
    assert.equal(json.resultTitle, "Developer mode is on");
    assert.equal(json.oldestGone, 404, "the oldest scan was trimmed");
  });
});

test("MongoDB and the JSON file behave the same", async () => {
  await tempDir(async dataDir => {
    const json = await historyScenario(await createStore({ dataDir }), dataDir);
    const mongo = await withFakeMongo(store => historyScenario(store, dataDir));

    assert.deepEqual(mongo, json);
    assert.equal(mongo.hasMongoId, false);
  });
});

test("a server without storage says so instead of pretending to save", async () => {
  await tempDir(async dataDir => {
    const { app } = build(dataDir, null);
    const response = await app.call("POST", "/api/mobilescan", { body: payload(), ...member });
    assert.equal(response.status, 503);
  });
});
