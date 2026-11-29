"use strict";

// Dependency-free tests: no express, dotenv or mongodb needed. The HTTP layer is exercised through
// the guard and limiter functions with minimal fake requests.

const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const { createStore, deepMerge, flattenPatch } = require("../src/store");
const { createGuards } = require("../src/shield/routes");
const { createBaselineLimiter } = require("../src/rateLimit");
const { mergeProtectionChecks } = require("../src/posture");
const { scoreFindings, RULES_VERSION } = require("../src/deviceAudit");
const { createWebService } = require("../src/web/service");

const tmp = () => fs.mkdtemp(path.join(os.tmpdir(), "cs-hardening-"));
const guards = createGuards(() => false);
const req = (extra = {}) => ({ headers: {}, socket: { remoteAddress: "127.0.0.1" }, ...extra });

function withEnv(value, run) {
  const before = process.env.ALLOW_OPEN_MODE_MUTATION;
  if (value === undefined) delete process.env.ALLOW_OPEN_MODE_MUTATION;
  else process.env.ALLOW_OPEN_MODE_MUTATION = value;
  try {
    return run();
  } finally {
    if (before === undefined) delete process.env.ALLOW_OPEN_MODE_MUTATION;
    else process.env.ALLOW_OPEN_MODE_MUTATION = before;
  }
}

// ---- Mongo -> JSON fallback --------------------------------------------------------------------

test("createStore falls back to JSON when MongoDB cannot start", async () => {
  const dataDir = await tmp();
  const seen = [];
  const store = await createStore({ mongoUri: "not-a-mongo-uri://nowhere", dataDir, onFallback: e => seen.push(e) });

  assert.notEqual(store.kind, "mongodb");
  assert.equal(seen.length, 1);
  await store.settings.save({ ok: true });
  assert.deepEqual(await store.settings.get(), { ok: true });
});

// ---- rate limiter ------------------------------------------------------------------------------

function run(limiter, method, address = "10.0.0.1") {
  const out = { headers: {} };
  const res = {
    setHeader: (k, v) => (out.headers[k] = v),
    status(code) {
      out.status = code;
      return this;
    },
    json(body) {
      out.body = body;
      return this;
    }
  };
  let passed = false;
  limiter({ method, socket: { remoteAddress: address } }, res, () => (passed = true));
  return { passed, ...out };
}

test("baseline limiter: 429 with Retry-After after the cap, per caller, per window", () => {
  let clock = 1000;
  const limiter = createBaselineLimiter({ max: 2, windowMs: 60_000, now: () => clock });

  assert.equal(run(limiter, "GET").passed, true);
  assert.equal(run(limiter, "PATCH").passed, true);
  const blocked = run(limiter, "GET");
  assert.equal(blocked.passed, false);
  assert.equal(blocked.status, 429);
  assert.ok(Number(blocked.headers["Retry-After"]) > 0);

  assert.equal(run(limiter, "GET", "10.0.0.2").passed, true, "another caller is unaffected");
  assert.equal(run(limiter, "POST").passed, true, "POST keeps its own limiters");

  clock += 60_001;
  assert.equal(run(limiter, "GET").passed, true, "window resets");
});

// ---- RBAC --------------------------------------------------------------------------------------

test("RBAC: members are blocked from mutations, allowed only where a route opts in", () => {
  const member = req({ apiRole: "member", session: { id: "s1" }, user: { username: "m" } });

  assert.equal(guards.identify(member), null);
  assert.throws(() => guards.requireMutation(member), error => error.statusCode === 403);
  assert.equal(guards.requireMutation(member, { allowMember: true }).key, "session:s1");
});

test("RBAC: owners and the admin token can mutate; the viewer token cannot", () => {
  const owner = req({ apiRole: "admin", session: { id: "s2" } });
  assert.equal(guards.requireMutation(owner).key, "session:s2");
  assert.equal(guards.requireMutation(req({ apiRole: "admin" })).key, "admin-token");
  assert.throws(() => guards.requireMutation(req({ apiRole: "viewer" })), error => error.statusCode === 403);
  assert.throws(
    () => guards.requireMutation(req({ apiRole: "viewer" }), { allowMember: true }),
    error => error.statusCode === 403
  );
});

test("RBAC: open-mode loopback mutation needs ALLOW_OPEN_MODE_MUTATION=1 and never works remotely", () => {
  withEnv(undefined, () => assert.throws(() => guards.requireMutation(req()), error => error.statusCode === 403));
  withEnv("0", () => assert.equal(guards.identify(req()), null));
  withEnv("1", () => {
    assert.equal(guards.requireMutation(req()).key, "local-open");
    assert.equal(guards.identify(req({ socket: { remoteAddress: "203.0.113.9" } })), null);
  });
});

// ---- hostname-only logging ---------------------------------------------------------------------

test("web events never persist the text before an @", async () => {
  const store = await createStore({ dataDir: await tmp() });
  const web = createWebService({ store });
  await web.updateSettings({ enabled: true });

  const result = await web.check("https://spoofedname:zzz123@example.net/login", { callerKey: "t" });
  assert.equal(result.logged, true);

  const stored = JSON.stringify(await store.webEvents.all(50));
  assert.ok(stored.includes("example.net"));
  assert.equal(stored.includes("spoofedname"), false);
  assert.equal(stored.includes("zzz123"), false);
  web.close();
});

// ---- settings merge ----------------------------------------------------------------------------

test("settings patches deep-merge in the JSON store and flatten for MongoDB", async () => {
  assert.deepEqual(deepMerge({ a: { x: 1, y: 2 }, l: [1] }, { a: { y: 3 }, l: [2] }), { a: { x: 1, y: 3 }, l: [2] });
  assert.deepEqual(flattenPatch({ web: { warnScore: 50, nested: { k: 1 } }, usb: { enabled: true }, e: {} }), {
    "web.warnScore": 50,
    "web.nested.k": 1,
    "usb.enabled": true,
    e: {}
  });

  const store = await createStore({ dataDir: await tmp() });
  await store.settings.save({ web: { enabled: true, warnScore: 40 }, usb: { enabled: false } });
  const after = await store.settings.save({ web: { warnScore: 60 } });
  assert.deepEqual(after.web, { enabled: true, warnScore: 60 });
  assert.deepEqual(after.usb, { enabled: false });
});

// ---- withShieldCheck rescoring -----------------------------------------------------------------

test("protection checks are replaced and the posture is rescored", () => {
  const check = (id, status, severity) => ({ id, title: id, status, severity, detail: "", recommendation: "" });
  const stale = [check("firewall", "pass", "info"), check("web-protection", "pass", "low")];
  const services = {
    shield: { postureCheck: () => check("ransomware-shield", "pass", "low") },
    usb: { postureCheck: () => check("usb-autoscan", "pass", "low") },
    web: { postureCheck: () => check("web-protection", "warn", "low") }
  };

  const merged = mergeProtectionChecks(stale, services, scoreFindings);
  assert.deepEqual(merged.checks.map(c => c.id).sort(), ["firewall", "ransomware-shield", "usb-autoscan", "web-protection"]);
  assert.equal(merged.checks.find(c => c.id === "web-protection").status, "warn");
  assert.equal(merged.postureScore, scoreFindings(merged.checks).score);
  assert.ok(merged.postureScore < 100);
});

// ---- version consistency -----------------------------------------------------------------------

test("RULES_VERSION matches the README and Flutter fixtures", async () => {
  const root = path.join(__dirname, "..");
  const readme = await fs.readFile(path.join(root, "README.md"), "utf8");

  for (const found of readme.match(/Rules version `([\d.]+)`/g) || []) assert.ok(found.includes(RULES_VERSION), found);
  assert.ok(readme.includes(`is now ${RULES_VERSION}`));

  for (const name of ["summary", "protection"]) {
    const text = await fs.readFile(path.join(root, "flutter_app/test/fixtures", `${name}.json`), "utf8");
    assert.equal(JSON.parse(text).rulesVersion, RULES_VERSION, name);
  }
});
