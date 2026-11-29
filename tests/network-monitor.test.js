"use strict";

// Phase 4: network & firewall monitor. Needs no express, dotenv or mongodb: HTTP handlers are called
// with fake requests, the server-side limiter is tested directly, and MongoDB is replaced by a small
// in-memory fake so the JSON and MongoDB stores can be compared on the same operations.

const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const Module = require("node:module");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const audit = require("../src/networkAudit");
const config = require("../src/network/config");
const { analyze } = require("../src/network/detect");
const { createNetworkService, MAX_SCANS } = require("../src/network/service");
const { registerNetworkRoutes } = require("../src/network/routes");
const { createBaselineLimiter } = require("../src/rateLimit");
const { mergeProtectionChecks } = require("../src/posture");
const { scoreFindings } = require("../src/deviceAudit");
const { createStore } = require("../src/store");

const tmp = () => fs.mkdtemp(path.join(os.tmpdir(), "cs-network-"));
const settings = (extra = {}) => ({ ...config.defaultSettings(), enabled: true, ...extra });

const conn = (extra = {}) => ({
  process: "tool",
  pid: 10,
  localAddress: "192.168.1.5",
  localPort: 50000,
  remoteAddress: "203.0.113.9",
  remotePort: 443,
  remoteScope: "public",
  ...extra
});

const snapshot = ({ services = [], connections = [], firewall = { known: true, on: true, detail: "" } } = {}) => ({
  exposure: { supported: true, total: services.length, networkBound: services.length, loopbackOnly: 0, riskyCount: services.filter(s => s.risky).length, services, notes: [], error: null },
  connections: { supported: true, connections, error: null },
  firewall,
  dns: { known: true, servers: [{ address: "192.168.1.1", kind: "local", note: "" }], error: null }
});

const riskyService = { protocol: "TCP", address: "0.0.0.0", port: 3389, scope: "network", process: "rdp", pid: 7, service: "Remote Desktop", risky: true, riskNote: "Remote Desktop is reachable from the network." };

// ---- read-only collectors ----------------------------------------------------------------------

test("collectors only ask for commands on the read-only list", async () => {
  for (const platform of ["darwin", "linux", "win32"]) {
    const asked = [];
    const runner = async (command, args) => {
      asked.push([command, ...args]);
      return { ok: false, stdout: "", stderr: "", message: "stub" };
    };

    await audit.collectNetworkPosture({ runner, platform, readFile: async () => { throw new Error("stub"); } });
    assert.ok(asked.length > 0, platform);
    for (const call of asked) assert.equal(audit.isAllowedCommand(call[0], call.slice(1)), true, `${platform}: ${call.join(" ")}`);
  }
});

test("the default runner refuses anything that is not on the list, without running it", async () => {
  for (const [command, args] of [["rm", ["-rf", "/tmp/x"]], ["sh", ["-c", "id"]], ["lsof", ["-nP", "-iTCP", "-sTCP:LISTEN", ";id"]], ["ss", []]]) {
    const result = await audit.runReadOnly(command, args);
    assert.equal(result.ok, false);
    assert.match(result.message, /not on the read-only list/);
  }
});

test("parses established connections from lsof, ss and netstat", () => {
  const lsof = "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\nnode 1234 me 23u IPv4 0x1 0t0 TCP 192.168.1.5:54321->203.0.113.9:443 (ESTABLISHED)\nnode 1234 me 24u IPv4 0x2 0t0 TCP 127.0.0.1:3000 (LISTEN)\n";
  assert.deepEqual(audit.parseEstablishedLsof(lsof).map(c => [c.process, c.pid, c.remoteAddress, c.remotePort, c.remoteScope]), [["node", 1234, "203.0.113.9", 443, "public"]]);

  const ss = "Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n0 0 192.168.1.5:5000 10.0.0.2:22 users:((\"ssh\",pid=9,fd=3))\n";
  assert.deepEqual(audit.parseEstablishedSs(ss).map(c => [c.process, c.remoteScope, c.remotePort]), [["ssh", "private", 22]]);

  const netstat = "  TCP    192.168.1.5:5000    203.0.113.9:3389    ESTABLISHED    42\n  TCP    0.0.0.0:135    0.0.0.0:0    LISTENING    4\n";
  assert.deepEqual(audit.parseEstablishedNetstat(netstat, new Map([[42, "mstsc.exe"]])).map(c => [c.process, c.remotePort]), [["mstsc.exe", 3389]]);
});

test("classifies addresses and never guesses for text that is not an address", () => {
  assert.equal(audit.classifyAddress("10.1.2.3"), "private");
  assert.equal(audit.classifyAddress("172.20.0.1"), "private");
  assert.equal(audit.classifyAddress("127.0.0.1"), "loopback");
  assert.equal(audit.classifyAddress("fe80::1"), "private");
  assert.equal(audit.classifyAddress("203.0.113.9"), "public");
  assert.equal(audit.classifyAddress("example.org"), "unknown");
});

test("firewall and DNS readings say Not checked when the output has no answer", async () => {
  assert.equal(audit.parseFirewall("darwin", "Firewall is enabled. (State = 1)").on, true);
  assert.equal(audit.parseFirewall("win32", "State ON\nState OFF\n").on, false);
  assert.equal(audit.parseFirewall("linux", "Status: inactive").on, false);
  assert.equal(audit.parseFirewall("linux", "ERROR: You need to be root").known, false);

  const none = await audit.collectFirewall({ platform: "linux", runner: async () => ({ ok: false, stdout: "", stderr: "ERROR: need root", message: "x" }) });
  assert.equal(none.known, false);
  assert.match(none.detail, /^Not checked/);

  assert.deepEqual(audit.parseDnsServers("nameserver 1.1.1.1\nnameserver[0] : 192.168.1.1\n# nameserver 8.8.8.8\nsearch lan"), ["1.1.1.1", "192.168.1.1"]);
  const dns = await audit.collectDns({ platform: "linux", readFile: async () => "nameserver 1.1.1.1\nnameserver 198.51.100.7\nnameserver 127.0.0.53\n" });
  assert.deepEqual(dns.servers.map(s => s.kind), ["known-public", "other", "local"]);
  assert.equal((await audit.collectDns({ platform: "linux", readFile: async () => { throw new Error("no file"); } })).known, false);
});

// ---- settings validation -----------------------------------------------------------------------

test("settings: off by default, strict patches, lenient loading", () => {
  const base = config.defaultSettings();
  assert.deepEqual(base, { enabled: false, outbound: true, burstThreshold: 60, intervalMinutes: 0, ignoredProcesses: [] });

  const bad = [{ enabled: "yes" }, { burstThreshold: 5 }, { burstThreshold: 501 }, { burstThreshold: 20.5 }, { intervalMinutes: 3 }, { intervalMinutes: 2000 }, { ignoredProcesses: "x" }, { ignoredProcesses: ["a; rm -rf /"] }, { ignoredProcesses: [1] }, { shell: "id" }];
  for (const patch of bad) assert.throws(() => config.applySettingsPatch(base, patch), error => error.statusCode === 400, JSON.stringify(patch));
  assert.throws(() => config.applySettingsPatch(base, [1]), error => error.statusCode === 400);
  assert.throws(() => config.applySettingsPatch(base, { ignoredProcesses: Array.from({ length: 51 }, (_, i) => `p${i}`) }), error => error.statusCode === 400);

  const next = config.applySettingsPatch(base, { enabled: true, burstThreshold: 100, intervalMinutes: 15, ignoredProcesses: ["Chrome", "chrome", "node.exe"] });
  assert.deepEqual(next, { enabled: true, outbound: true, burstThreshold: 100, intervalMinutes: 15, ignoredProcesses: ["Chrome", "node.exe"] });

  assert.deepEqual(config.normalizeStored({ enabled: true, burstThreshold: "x", intervalMinutes: 1, ignoredProcesses: ["ok", "bad;name"] }), { enabled: true, outbound: true, burstThreshold: 60, intervalMinutes: 0, ignoredProcesses: ["ok"] });
  assert.deepEqual(config.normalizeStored(null), base);
});

// ---- alert scoring -----------------------------------------------------------------------------

test("alerts: exposed sensitive service is medium, and high when the firewall is known to be off", () => {
  const on = analyze(snapshot({ services: [riskyService] }), settings());
  assert.deepEqual(on.map(f => [f.kind, f.severity]), [["exposed-service", "medium"]]);

  const off = analyze(snapshot({ services: [riskyService], firewall: { known: true, on: false, detail: "" } }), settings());
  assert.equal(off[0].severity, "high");

  const unknown = analyze(snapshot({ services: [riskyService], firewall: { known: false, on: null, detail: "Not checked" } }), settings());
  assert.equal(unknown[0].severity, "medium", "an unreadable firewall is never assumed off");
});

test("alerts: clear-text and remote-admin connections to the internet, never private or loopback ones", () => {
  const found = analyze(
    snapshot({
      connections: [
        conn({ remotePort: 23 }),
        conn({ remotePort: 3389, process: "mstsc" }),
        conn({ remotePort: 23, remoteAddress: "10.0.0.2", remoteScope: "private" }),
        conn({ remotePort: 445, remoteAddress: "127.0.0.1", remoteScope: "loopback" }),
        conn({ remotePort: 443 })
      ]
    }),
    settings()
  );

  assert.deepEqual(found.map(f => f.kind).sort(), ["cleartext-outbound", "remote-admin-outbound"]);
});

test("alerts: connection burst uses your limit, and ignored programs and the outbound switch are honoured", () => {
  const many = Array.from({ length: 12 }, (_, i) => conn({ process: "scanner", remoteAddress: `203.0.113.${i + 1}` }));

  assert.equal(analyze(snapshot({ connections: many }), settings({ burstThreshold: 10 })).filter(f => f.kind === "connection-burst").length, 1);
  assert.equal(analyze(snapshot({ connections: many }), settings({ burstThreshold: 13 })).length, 0);
  assert.equal(analyze(snapshot({ connections: many }), settings({ burstThreshold: 10, ignoredProcesses: ["SCANNER"] })).length, 0);
  assert.equal(analyze(snapshot({ connections: many }), settings({ burstThreshold: 10, outbound: false })).length, 0);
});

test("alerts: nothing is raised from a part that could not be read", () => {
  const broken = { exposure: { supported: false, services: [], error: "x" }, connections: { supported: false, connections: [], error: "y" }, firewall: { known: false, on: null } };
  assert.deepEqual(analyze(broken, settings()), []);
});

// ---- service: lifecycle, limits, posture -------------------------------------------------------

async function makeService(extra = {}) {
  const store = await createStore({ dataDir: await tmp() });
  let clock = Date.parse("2026-11-29T00:00:00Z");
  let current = snapshot({ services: [riskyService] });
  const service = createNetworkService({ store, collect: async () => current, now: () => clock, ...extra });
  return { store, service, set: next => (current = next), tick: ms => (clock += ms) };
}

test("scan with the monitor off shows results but saves nothing", async () => {
  const { store, service } = await makeService();
  const result = await service.scan({ callerKey: "a" });

  assert.equal(result.persisted, false);
  assert.equal(result.findings.length, 1);
  assert.deepEqual(await store.networkEvents.all(), []);
  assert.equal(service.postureCheck().status, "warn");
  service.close();
});

test("alerts open once, count repeats, stay dismissed, and stop counting when the cause is gone", async () => {
  const { store, service, set, tick } = await makeService();
  await service.updateSettings({ enabled: true });

  assert.equal((await service.scan({ callerKey: "a" })).opened, 1);
  assert.equal((await service.scan({ callerKey: "a" })).opened, 0);

  let [alert] = await store.networkEvents.all();
  assert.equal(alert.count, 2);
  assert.equal(alert.status, "open");
  assert.equal(alert.active, true);
  assert.equal((await store.networkEvents.all()).length, 1);
  assert.equal(service.postureCheck().status, "fail");

  set(snapshot());
  tick(1000);
  await service.scan({ callerKey: "a" });
  [alert] = await store.networkEvents.all();
  assert.equal(alert.status, "open");
  assert.equal(alert.active, false);
  assert.equal(service.postureCheck().status, "pass");

  set(snapshot({ services: [riskyService] }));
  await service.scan({ callerKey: "a" });
  const dismissed = await service.dismiss(alert.id, { callerLabel: "test" });
  assert.equal(dismissed.alert.status, "dismissed");
  assert.equal(service.postureCheck().status, "pass");

  await service.scan({ callerKey: "a" });
  assert.equal((await store.networkEvents.all()).length, 1, "a dismissed alert is not reopened");
  assert.equal((await store.networkEvents.get(alert.id)).status, "dismissed");
  await assert.rejects(() => service.dismiss("missing"), error => error.statusCode === 404);
  service.close();
});

test("posture check: off is a small warning, open alerts cost by their highest severity, once", async () => {
  const { service, set } = await makeService();
  assert.equal(service.postureCheck().status, "unknown", "not loaded yet is never reported as a pass");
  await service.ready;
  assert.deepEqual([service.postureCheck().status, service.postureCheck().severity], ["warn", "low"]);

  await service.updateSettings({ enabled: true });
  assert.equal(service.postureCheck().status, "pass");

  const stale = [{ id: "firewall", status: "pass", severity: "info" }, { id: "network-monitor", status: "pass", severity: "low" }];
  const others = { shield: { postureCheck: () => ({ id: "ransomware-shield", status: "pass", severity: "low" }) }, usb: { postureCheck: () => ({ id: "usb-autoscan", status: "pass", severity: "low" }) }, web: { postureCheck: () => ({ id: "web-protection", status: "pass", severity: "low" }) } };

  await service.scan({ callerKey: "a" });
  assert.deepEqual([service.postureCheck().status, service.postureCheck().severity], ["fail", "medium"]);
  const medium = mergeProtectionChecks(stale, { ...others, network: service }, scoreFindings);
  assert.equal(medium.postureScore, 90);
  assert.equal(medium.checks.filter(c => c.id === "network-monitor").length, 1);

  set(snapshot({ services: [riskyService], firewall: { known: true, on: false, detail: "" } }));
  await service.scan({ callerKey: "a" });
  assert.equal(service.postureCheck().severity, "high");
  assert.equal(mergeProtectionChecks(stale, { ...others, network: service }, scoreFindings).postureScore, 82);

  assert.equal(mergeProtectionChecks(stale, others, scoreFindings).checks.some(c => c.id === "network-monitor"), false, "no network service, no network check");
  service.close();
});

test("scan limiter: a strict per-caller cap, a window that resets, and one scan at a time", async () => {
  const { service, tick } = await makeService();

  for (let i = 0; i < MAX_SCANS; i += 1) await service.scan({ callerKey: "a" });
  await assert.rejects(() => service.scan({ callerKey: "a" }), error => error.statusCode === 429);
  await service.scan({ callerKey: "b" });

  tick(10 * 60 * 1000 + 1);
  await service.scan({ callerKey: "a" });

  let release;
  const gate = new Promise(resolve => (release = resolve));
  const slow = createNetworkService({ store: await createStore({ dataDir: await tmp() }), collect: async () => { await gate; return snapshot(); } });
  const first = slow.scan({ callerKey: "x" });
  await new Promise(resolve => setImmediate(resolve));
  await assert.rejects(() => slow.scan({ callerKey: "y" }), error => error.statusCode === 409);
  release();
  await first;
  service.close();
  slow.close();
});

test("baseline limiter covers the network routes the same way as the others", () => {
  const limiter = createBaselineLimiter({ max: 1 });
  const res = () => ({ headers: {}, setHeader(k, v) { this.headers[k] = v; }, status(code) { this.code = code; return this; }, json() { return this; } });
  let passes = 0;
  const hit = method => { const r = res(); limiter({ method, socket: { remoteAddress: "10.9.9.9" } }, r, () => (passes += 1)); return r; };

  hit("GET");
  assert.equal(hit("PATCH").code, 429);
  assert.equal(hit("POST").code, undefined, "POST /scan is covered by its own limiter");
  assert.equal(passes, 2);
});

test("timer: scans on the chosen interval only while enabled, and stops on close", async () => {
  const handles = [];
  const timers = { set: (fn, ms) => { const h = { fn, ms, cleared: false, unref() {} }; handles.push(h); return h; }, clear: h => (h.cleared = true) };
  const { service } = await makeService({ timers });

  await service.updateSettings({ intervalMinutes: 15 });
  assert.equal(handles.length, 0, "off means no timer");
  await service.updateSettings({ enabled: true });
  assert.equal(handles.at(-1).ms, 15 * 60 * 1000);
  await service.updateSettings({ intervalMinutes: 0 });
  assert.equal(handles.at(-1).cleared, true);
  await service.updateSettings({ intervalMinutes: 30 });
  const live = handles.at(-1);
  service.close();
  assert.equal(live.cleared, true);
});

// ---- RBAC on the routes ------------------------------------------------------------------------

function mountRoutes() {
  const handlers = {};
  const app = {};
  for (const method of ["get", "patch", "post"]) app[method] = (url, fn) => (handlers[`${method.toUpperCase()} ${url}`] = fn);
  const calls = [];
  const network = {
    status: async () => ({ ok: true }),
    updateSettings: async patch => (calls.push(["settings", patch]), { ok: true }),
    scan: async arg => (calls.push(["scan", arg.callerKey]), { ok: true }),
    dismiss: async id => (calls.push(["dismiss", id]), { ok: true })
  };
  registerNetworkRoutes(app, { network, isAllowedOrigin: () => false });
  return { handlers, calls };
}

async function call(handlers, key, request) {
  const out = {};
  const res = { status(code) { out.status = code; return this; }, json(body) { out.status ??= 200; out.body = body; return this; } };
  await handlers[key]({ headers: {}, socket: { remoteAddress: "127.0.0.1" }, params: {}, body: {}, ...request }, res);
  return out;
}

const MUTATIONS = [
  ["PATCH /api/network/settings", {}],
  ["POST /api/network/scan", {}],
  ["POST /api/network/alerts/:id/dismiss", { params: { id: "abc" } }]
];

test("RBAC: members, the viewer token and open mode get 403 on every network mutation; reads work", async () => {
  const { handlers, calls } = mountRoutes();
  const before = process.env.ALLOW_OPEN_MODE_MUTATION;
  delete process.env.ALLOW_OPEN_MODE_MUTATION;

  try {
    const blocked = [{ apiRole: "member", session: { id: "s1" } }, { apiRole: "viewer" }, {}];
    for (const [key, extra] of MUTATIONS) for (const who of blocked) assert.equal((await call(handlers, key, { ...extra, ...who })).status, 403, `${key} ${JSON.stringify(who)}`);
    assert.equal(calls.length, 0, "nothing reached the service");

    for (const who of [{ apiRole: "member", session: { id: "s1" } }, { apiRole: "viewer" }, {}]) assert.equal((await call(handlers, "GET /api/network", who)).status, 200);

    const owner = { apiRole: "admin", session: { id: "s2" } };
    for (const [key, extra] of MUTATIONS) assert.equal((await call(handlers, key, { ...extra, ...owner })).status, 200, key);
    assert.equal((await call(handlers, "POST /api/network/scan", { apiRole: "admin" })).status, 200, "admin token");
    assert.deepEqual(calls.map(c => c[0]), ["settings", "scan", "dismiss", "scan"]);

    process.env.ALLOW_OPEN_MODE_MUTATION = "1";
    assert.equal((await call(handlers, "POST /api/network/scan", {})).status, 200, "open mode with the flag");
    assert.equal((await call(handlers, "POST /api/network/scan", { socket: { remoteAddress: "203.0.113.5" } })).status, 403, "never from another machine");
  } finally {
    if (before === undefined) delete process.env.ALLOW_OPEN_MODE_MUTATION;
    else process.env.ALLOW_OPEN_MODE_MUTATION = before;
  }
});

test("routes: a foreign Origin is refused and an oversized id is a 404", async () => {
  const { handlers } = mountRoutes();
  const owner = { apiRole: "admin", session: { id: "s2" } };

  assert.equal((await call(handlers, "POST /api/network/scan", { ...owner, headers: { origin: "https://evil.example", host: "localhost:3000" } })).status, 403);
  assert.equal((await call(handlers, "POST /api/network/alerts/:id/dismiss", { ...owner, params: { id: "x".repeat(65) } })).status, 404);
});

// ---- storage parity: JSON store and MongoDB store ----------------------------------------------

function fakeMongo() {
  const collections = new Map();

  const setPath = (doc, dotted, value) => {
    const keys = dotted.split(".");
    let node = doc;
    for (const key of keys.slice(0, -1)) node = node[key] && typeof node[key] === "object" ? node[key] : (node[key] = {});
    node[keys.at(-1)] = value;
  };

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
        toArray: async () => rows.map(({ _id, ...rest }) => ({ ...(_id === undefined ? {} : {}), ...JSON.parse(JSON.stringify(rest)) }))
      };
      return cursor;
    }
    async findOne(filter) {
      const doc = this.docs.find(item => matches(item, filter));
      if (!doc) return null;
      const copy = JSON.parse(JSON.stringify(doc));
      if (filter._id === undefined) delete copy._id;
      return copy;
    }
    async updateOne(filter, update, options = {}) {
      let doc = this.docs.find(item => matches(item, filter));
      if (!doc && options.upsert) this.docs.push((doc = { ...filter }));
      if (doc) for (const [key, value] of Object.entries(update.$set || {})) setPath(doc, key, JSON.parse(JSON.stringify(value)));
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

const event = (id, startedAt, extra = {}) => ({ id, fingerprint: `exposed:TCP:${id}`, kind: "exposed-service", severity: "medium", status: "open", active: true, title: "t", detail: "d", why: "w", process: "p", remote: null, port: 3389, protocol: "TCP", count: 1, startedAt, firstSeen: startedAt, lastSeen: startedAt, updatedAt: startedAt, ...extra });

async function exercise(store) {
  const out = {};
  await store.networkEvents.upsert(event("a", "2026-11-01T00:00:00Z"));
  await store.networkEvents.upsert(event("b", "2026-11-02T00:00:00Z"));
  await store.networkEvents.upsert(event("c", "2026-11-03T00:00:00Z"));
  await store.networkEvents.upsert(event("a", "2026-11-01T00:00:00Z", { status: "dismissed", count: 4 }));

  out.all = (await store.networkEvents.all()).map(e => [e.id, e.status, e.count]);
  out.limited = (await store.networkEvents.all(2)).map(e => e.id);
  out.get = await store.networkEvents.get("a");
  out.missing = await store.networkEvents.get("zzz");
  out.pruned = await store.networkEvents.prune(2);
  out.afterPrune = (await store.networkEvents.all()).map(e => e.id);
  out.cleared = await store.networkEvents.clear();
  out.afterClear = (await store.networkEvents.all()).length;

  await store.settings.save({ network: { supported: true, total: 3 } });
  await store.settings.save({ networkMonitor: { enabled: true, outbound: true, burstThreshold: 60, intervalMinutes: 0, ignoredProcesses: ["a"] } });
  out.settings = await store.settings.save({ networkMonitor: { burstThreshold: 90 } });
  return out;
}

test("storage parity: networkEvents and the networkMonitor settings behave the same in JSON and MongoDB", async () => {
  const json = await exercise(await createStore({ dataDir: await tmp() }));
  const mongo = await withFakeMongo(store => exercise(store));

  assert.deepEqual(mongo, json);
  assert.deepEqual(json.all, [["c", "open", 1], ["b", "open", 1], ["a", "dismissed", 4]]);
  assert.deepEqual(json.afterPrune, ["c", "b"]);
  assert.deepEqual(json.settings.networkMonitor, { enabled: true, outbound: true, burstThreshold: 90, intervalMinutes: 0, ignoredProcesses: ["a"] }, "a partial patch keeps nested keys");
  assert.deepEqual(json.settings.network, { supported: true, total: 3 }, "the existing socket snapshot is untouched");
});

test("a store file written before Phase 4 loads with no network alerts", async () => {
  const dir = await tmp();
  await fs.writeFile(path.join(dir, "store.json"), JSON.stringify({ events: [], settings: { web: { enabled: true } } }));
  const store = await createStore({ dataDir: dir });

  assert.deepEqual(await store.networkEvents.all(), []);
  assert.deepEqual((await store.settings.get()).web, { enabled: true });
});

test("saved network alerts keep only a program name, a remote address and ports", async () => {
  const { store, service, set } = await makeService();
  set(snapshot({ connections: [conn({ remotePort: 23, process: "ftpish" })] }));
  await service.updateSettings({ enabled: true });
  await service.scan({ callerKey: "a" });

  const [saved] = await store.networkEvents.all();
  assert.deepEqual(Object.keys(saved).sort(), ["active", "count", "detail", "fingerprint", "firstSeen", "id", "kind", "lastSeen", "port", "process", "protocol", "remote", "severity", "startedAt", "status", "title", "updatedAt", "why"]);
  assert.equal(saved.remote, "203.0.113.9");
  service.close();
});
