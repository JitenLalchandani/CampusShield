"use strict";

// Docker files, static cache headers, response compression and JSON-store startup.
// The header and compression tests run through plain node:http, so they need no express. One
// extra test checks the real server wiring and is skipped where express or dotenv is missing.

const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const http = require("node:http");
const Module = require("node:module");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const zlib = require("node:zlib");

const { createCompression, pickEncoding } = require("../src/compress");
const { cacheControlFor, setStaticHeaders } = require("../src/staticHeaders");
const { createStore } = require("../src/store");

const ROOT = path.join(__dirname, "..");
const PUBLIC = path.join(ROOT, "public");

// ---- helpers -----------------------------------------------------------------------------------

function request(port, urlPath, { method = "GET", headers = {} } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, path: urlPath, method, headers }, res => {
      const chunks = [];
      res.on("data", chunk => chunks.push(chunk));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
    });
    req.on("error", reject);
    req.end();
  });
}

const MIME = { ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".html": "text/html; charset=utf-8", ".png": "image/png", ".svg": "image/svg+xml" };

// A tiny server that uses the same two modules as src/server.js.
async function withMiniServer(run) {
  const server = http.createServer((req, res) => {
    createCompression()(req, res, async () => {
      const url = new URL(req.url, "http://x");

      if (url.pathname === "/api/big") {
        const body = JSON.stringify({ items: Array.from({ length: 400 }, (_, i) => ({ id: i, name: `item-${i}` })) });
        res.setHeader("Content-Type", "application/json; charset=utf-8");
        return res.end(body);
      }

      if (url.pathname === "/api/small") {
        res.setHeader("Content-Type", "application/json");
        return res.end(JSON.stringify({ ok: true }));
      }

      if (url.pathname === "/events") {
        res.setHeader("Content-Type", "text/event-stream");
        res.write(`data: ${"x".repeat(3000)}\n\n`);
        return res.end();
      }

      if (url.pathname === "/stream") {
        res.setHeader("Content-Type", "text/plain");
        res.write("a".repeat(2000));
        res.write("b".repeat(2000));
        return res.end("c".repeat(2000));
      }

      const file = path.join(PUBLIC, path.normalize(url.pathname));
      if (!file.startsWith(PUBLIC)) return res.writeHead(403).end();

      try {
        const data = await fs.readFile(file);
        setStaticHeaders(res, file);
        res.setHeader("Content-Type", MIME[path.extname(file)] || "application/octet-stream");
        res.setHeader("Content-Length", data.length);
        res.setHeader("ETag", `"${data.length}-test"`);
        return res.end(data);
      } catch {
        return res.writeHead(404).end();
      }
    });
  });

  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));

  try {
    await run(server.address().port);
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
}

// ---- static cache headers ----------------------------------------------------------------------

test("cache headers: pages, the service worker and the manifest always revalidate", () => {
  assert.equal(cacheControlFor("/x/public/index.html"), "no-cache");
  assert.equal(cacheControlFor("/x/public/sw.js"), "no-cache");
  assert.equal(cacheControlFor("/x/public/manifest.webmanifest"), "no-cache");
});

test("cache headers: scripts and styles are short-lived, icons and fonts last a week", () => {
  assert.equal(cacheControlFor("/x/public/js/app.js"), "public, max-age=300, must-revalidate");
  assert.equal(cacheControlFor("/x/public/css/app.css"), "public, max-age=300, must-revalidate");
  assert.equal(cacheControlFor("/x/public/icons/icon-192.png"), "public, max-age=604800");
  assert.equal(cacheControlFor("/x/public/icons/favicon.svg"), "public, max-age=604800");
  assert.equal(cacheControlFor("/x/public/other.txt"), "public, max-age=3600");
});

test("cache headers are applied to real files in public/", async () => {
  await withMiniServer(async port => {
    const cache = async url => (await request(port, url)).headers["cache-control"];

    assert.equal(await cache("/index.html"), "no-cache");
    assert.equal(await cache("/sw.js"), "no-cache");
    assert.equal(await cache("/js/app.js"), "public, max-age=300, must-revalidate");
    assert.equal(await cache("/css/app.css"), "public, max-age=300, must-revalidate");
    assert.equal(await cache("/icons/icon-192.png"), "public, max-age=604800");
  });
});

// ---- compression -------------------------------------------------------------------------------

test("compression: Accept-Encoding is negotiated, with Brotli preferred over gzip", () => {
  assert.equal(pickEncoding("gzip, deflate, br"), "br");
  assert.equal(pickEncoding("gzip"), "gzip");
  assert.equal(pickEncoding("gzip;q=0, br;q=0"), null);
  assert.equal(pickEncoding("br;q=0, gzip"), "gzip");
  assert.equal(pickEncoding("*"), "br");
  assert.equal(pickEncoding("identity"), null);
  assert.equal(pickEncoding(undefined), null);
});

test("compression: large JSON and static text round-trip through Brotli and gzip", async () => {
  await withMiniServer(async port => {
    const raw = await fs.readFile(path.join(PUBLIC, "js", "app.js"));

    const br = await request(port, "/js/app.js", { headers: { "accept-encoding": "br, gzip" } });
    assert.equal(br.headers["content-encoding"], "br");
    assert.match(br.headers.vary, /Accept-Encoding/i);
    assert.equal(br.headers["content-length"], undefined);
    assert.match(br.headers.etag, /^W\//);
    assert.ok(br.body.length < raw.length / 2, "Brotli output is much smaller");
    assert.deepEqual(zlib.brotliDecompressSync(br.body), raw);

    const gz = await request(port, "/js/app.js", { headers: { "accept-encoding": "gzip" } });
    assert.equal(gz.headers["content-encoding"], "gzip");
    assert.deepEqual(zlib.gunzipSync(gz.body), raw);

    const json = await request(port, "/api/big", { headers: { "accept-encoding": "gzip" } });
    assert.equal(json.headers["content-encoding"], "gzip");
    assert.equal(JSON.parse(zlib.gunzipSync(json.body).toString()).items.length, 400);
  });
});

test("compression: multi-chunk responses are compressed as one stream", async () => {
  await withMiniServer(async port => {
    const res = await request(port, "/stream", { headers: { "accept-encoding": "gzip" } });
    assert.equal(res.headers["content-encoding"], "gzip");
    assert.equal(zlib.gunzipSync(res.body).toString(), "a".repeat(2000) + "b".repeat(2000) + "c".repeat(2000));
  });
});

test("compression: left alone when it would not help or could do harm", async () => {
  await withMiniServer(async port => {
    const ask = (url, extra = {}) => request(port, url, { headers: { "accept-encoding": "gzip, br" }, ...extra });

    const none = await request(port, "/js/app.js");
    assert.equal(none.headers["content-encoding"], undefined, "no Accept-Encoding, no compression");

    const small = await ask("/api/small");
    assert.equal(small.headers["content-encoding"], undefined, "under the size threshold");
    assert.match(small.headers.vary, /Accept-Encoding/i, "caches still learn the response can vary");

    const png = await ask("/icons/icon-192.png");
    assert.equal(png.headers["content-encoding"], undefined, "images are already compressed");

    const events = await ask("/events");
    assert.equal(events.headers["content-encoding"], undefined, "server-sent events stream uncompressed");

    const head = await ask("/js/app.js", { method: "HEAD" });
    assert.equal(head.headers["content-encoding"], undefined);
    assert.equal(head.body.length, 0);
  });
});

// ---- startup without MongoDB ---------------------------------------------------------------------

test("createStore skips MongoDB immediately when MONGODB_URI is unset, empty or blank", async () => {
  const original = Module._load;
  Module._load = function guarded(request, ...rest) {
    if (request === "mongodb") throw new Error("the MongoDB driver must not be loaded without a URI");
    return original.call(this, request, ...rest);
  };

  try {
    for (const mongoUri of [undefined, "", "   ", null]) {
      const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), "cs-docker-"));
      let fellBack = false;
      const started = process.hrtime.bigint();
      const store = await createStore({ mongoUri, dataDir, onFallback: () => (fellBack = true) });
      const ms = Number(process.hrtime.bigint() - started) / 1e6;

      assert.equal(store.kind, "local-json", String(mongoUri));
      assert.equal(fellBack, false, "this is not a failed connection, so no fallback warning");
      assert.ok(ms < 500, `started in ${ms.toFixed(0)} ms, far below the 12 s Mongo timeout`);

      await store.settings.save({ ok: true });
      assert.deepEqual(await store.settings.get(), { ok: true });
    }
  } finally {
    Module._load = original;
  }
});

// ---- Docker files ------------------------------------------------------------------------------

const read = name => fs.readFile(path.join(ROOT, name), "utf8");

test("Dockerfile: multi-stage node:22-alpine, production install, non-root, health check", async () => {
  const dockerfile = await read("Dockerfile");

  assert.equal((dockerfile.match(/^FROM node:22-alpine/gm) || []).length, 2, "two stages");
  assert.match(dockerfile, /npm ci --omit=dev/);
  assert.match(dockerfile, /^USER node$/m);
  assert.match(dockerfile, /^ENV[^\n]*NODE_ENV=production/m);
  assert.match(dockerfile, /PORT=3000/);
  assert.match(dockerfile, /^EXPOSE 3000$/m);
  assert.match(dockerfile, /^HEALTHCHECK[\s\S]*\/api\/health/m);
  assert.match(dockerfile, /CAMPUSSHIELD_DATA_DIR=\/data/);
  assert.match(dockerfile, /^CMD \["node", "src\/server\.js"\]$/m);
  assert.ok(dockerfile.indexOf("USER node") < dockerfile.indexOf("CMD"), "the app runs as the node user");
  assert.doesNotMatch(dockerfile, /COPY \. /, "only src, public and package files are copied");
});

test(".dockerignore keeps secrets, clients, tests and local data out of the build", async () => {
  const lines = (await read(".dockerignore")).split(/\r?\n/).map(line => line.trim()).filter(line => line && !line.startsWith("#"));

  for (const entry of ["node_modules", ".git", ".env", "flutter_app", "android", "ios", "tests", ".tmp", "data"]) {
    assert.ok(lines.includes(entry), `${entry} is ignored`);
  }
});

test("docker-compose.yml: production env, named data volume, optional mongo profile", async () => {
  const compose = await read("docker-compose.yml");

  assert.match(compose, /NODE_ENV: production/);
  assert.match(compose, /campusshield-data:\/data/);
  assert.match(compose, /^volumes:\n {2}campusshield-data:/m);
  assert.match(compose, /MONGODB_URI: \$\{MONGODB_URI:-\}/);
  assert.match(compose, /^ {2}# mongo:/m);
  assert.match(compose, /^ {2}# {3}profiles: \["mongo"\]/m);
  assert.doesNotMatch(compose, /^ {2}mongo:/m, "mongo stays commented out by default");
});

test("README documents the Docker commands", async () => {
  const readme = await read("README.md");

  assert.match(readme, /docker compose up --build/);
  assert.match(readme, /docker build -t campusshield \./);
});

// ---- real server wiring (needs express and dotenv) ---------------------------------------------

const hasServerDeps = (() => {
  try {
    require.resolve("express");
    require.resolve("dotenv");
    return true;
  } catch {
    return false;
  }
})();

test("server: compression and cache headers are wired into createApp", { skip: !hasServerDeps && "express or dotenv is not installed" }, async () => {
  const { createApp } = require("../src/server");
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), "cs-docker-app-"));
  const store = await createStore({ dataDir });
  const app = createApp({ store, dataDir });
  const server = await new Promise(resolve => {
    const instance = app.listen(0, "127.0.0.1", () => resolve(instance));
  });
  const port = server.address().port;

  try {
    assert.equal((await request(port, "/sw.js")).headers["cache-control"], "no-cache");
    assert.equal((await request(port, "/index.html")).headers["cache-control"], "no-cache");
    assert.equal((await request(port, "/some/client/route")).headers["cache-control"], "no-cache");
    assert.equal((await request(port, "/js/app.js")).headers["cache-control"], "public, max-age=300, must-revalidate");
    assert.equal((await request(port, "/icons/icon-192.png")).headers["cache-control"], "public, max-age=604800");

    const raw = await fs.readFile(path.join(PUBLIC, "js", "views", "protection.js"));
    const res = await request(port, "/js/views/protection.js", { headers: { "accept-encoding": "br" } });
    assert.equal(res.headers["content-encoding"], "br");
    assert.deepEqual(zlib.brotliDecompressSync(res.body), raw);

    const health = await request(port, "/api/health", { headers: { "accept-encoding": "gzip" } });
    assert.equal(health.status, 200);
  } finally {
    server.close();
    for (const name of ["scanner", "shield", "usb", "web", "network"]) app.locals[name]?.close();
    await store.close();
    await fs.rm(dataDir, { recursive: true, force: true });
  }
});
