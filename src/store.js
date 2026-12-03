"use strict";

const fs = require("node:fs/promises");
const path = require("node:path");

// Ransomware shield alerts kept per store; the oldest are pruned beyond this.
const SHIELD_ALERT_LIMIT = 200;
// Scan history and full-device results keep the newest 50. A scan still running, and the always-on
// real-time record, are never trimmed.
const SCAN_HISTORY_LIMIT = 50;
const FULL_SCAN_LIMIT = 50;
const FULL_SCAN_FINDING_LIMIT = 2000;
const PINNED_SCAN_IDS = new Set(["realtime"]);

function trimFullScan(record) {
  const findings = Array.isArray(record.findings) ? record.findings.slice(0, FULL_SCAN_FINDING_LIMIT) : [];
  return { ...record, findings, findingsTruncated: Array.isArray(record.findings) && record.findings.length > findings.length };
}

function scanIdsToDrop(list, max) {
  const removable = list
    .filter(scan => !PINNED_SCAN_IDS.has(scan.id) && scan.status !== "running" && scan.status !== "watching")
    .sort((a, b) => Date.parse(b.startedAt || 0) - Date.parse(a.startedAt || 0));
  return removable.slice(max).map(scan => scan.id);
}
const USB_EVENT_LIMIT = 200;
const WEB_EVENT_LIMIT = 200;
const NETWORK_EVENT_LIMIT = 200;

class DuplicateIdError extends Error {
  constructor(id) {
    super(`Event ID already exists: ${id}`);
    this.name = "DuplicateIdError";
    this.code = 11000;
  }
}

class DuplicateEmailError extends Error {
  constructor(email) {
    super(`An account already uses ${email}`);
    this.name = "DuplicateEmailError";
    this.code = "DUPLICATE_EMAIL";
  }
}

class DuplicateUsernameError extends Error {
  constructor(username) {
    super(`An account already uses the username ${username}`);
    this.name = "DuplicateUsernameError";
    this.code = "DUPLICATE_USERNAME";
  }
}

function copy(value) {
  return value == null ? value : JSON.parse(JSON.stringify(value));
}

function byTimeDesc(a, b) {
  return Date.parse(b.time || 0) - Date.parse(a.time || 0);
}

const isPlain = value => value && typeof value === "object" && !Array.isArray(value);

// Nested objects merge key by key; arrays and scalars replace.
function deepMerge(base, patch) {
  const out = { ...base };
  for (const [key, value] of Object.entries(patch || {})) {
    out[key] = isPlain(value) && isPlain(out[key]) ? deepMerge(out[key], value) : value;
  }
  return out;
}

// Same rule for MongoDB: turn nested objects into dotted $set paths.
function flattenPatch(patch, prefix = "", out = {}) {
  for (const [key, value] of Object.entries(patch || {})) {
    const path = prefix + key;
    if (isPlain(value) && Object.keys(value).length) flattenPatch(value, `${path}.`, out);
    else out[path] = value;
  }
  return out;
}

async function createStore({ mongoUri, dataDir, onFallback }) {
  // An empty or blank MONGODB_URI means "no MongoDB": go straight to the JSON store without
  // loading the driver or waiting for a connection timeout.
  const uri = typeof mongoUri === "string" ? mongoUri.trim() : "";

  if (uri) {
    let mongo;

    try {
      mongo = createMongoStore(uri);
      await mongo.init();
      return mongo;
    } catch (error) {
      try {
        await mongo?.close?.();
      } catch {
        // Nothing useful to do if a half-open client will not close.
      }

      (onFallback || (() => {}))(error);
    }
  }

  const store = createJsonStore(dataDir);
  await store.init();
  return store;
}

function createJsonStore(dir) {
  const file = path.join(dir, "store.json");
  const state = {
    events: [],
    actions: [],
    audit: [],
    devices: [],
    scans: [],
    fullScans: [],
    quarantine: [],
    shieldAlerts: [],
    usbEvents: [],
    webEvents: [],
    networkEvents: [],
    settings: {},
    users: [],
    sessions: []
  };
  let loading = null;
  let writes = Promise.resolve();

  async function load() {
    if (loading) return loading;

    loading = (async () => {
      await fs.mkdir(dir, { recursive: true });

      try {
        const raw = await fs.readFile(file, "utf8");
        const parsed = JSON.parse(raw);

        if (parsed && typeof parsed === "object") {
          state.events = Array.isArray(parsed.events) ? parsed.events : [];
          state.actions = Array.isArray(parsed.actions) ? parsed.actions : [];
          state.audit = Array.isArray(parsed.audit) ? parsed.audit : [];
          state.devices = Array.isArray(parsed.devices) ? parsed.devices : [];
          state.scans = Array.isArray(parsed.scans) ? parsed.scans : [];
          state.quarantine = Array.isArray(parsed.quarantine) ? parsed.quarantine : [];
          state.fullScans = Array.isArray(parsed.fullScans) ? parsed.fullScans : [];
          // Older store files have no shieldAlerts key; a missing key means no alerts yet.
          state.shieldAlerts = Array.isArray(parsed.shieldAlerts) ? parsed.shieldAlerts : [];
          state.usbEvents = Array.isArray(parsed.usbEvents) ? parsed.usbEvents : [];
          state.webEvents = Array.isArray(parsed.webEvents) ? parsed.webEvents : [];
          state.networkEvents = Array.isArray(parsed.networkEvents) ? parsed.networkEvents : [];
          state.settings =
            parsed.settings && typeof parsed.settings === "object" && !Array.isArray(parsed.settings)
              ? parsed.settings
              : {};
          state.users = Array.isArray(parsed.users) ? parsed.users : [];
          state.sessions = Array.isArray(parsed.sessions) ? parsed.sessions : [];
        }
      } catch (error) {
        if (error.code !== "ENOENT") throw error;
      }
    })();

    return loading;
  }

  function persist() {
    const next = writes.then(async () => {
      const temp = `${file}.tmp`;
      await fs.writeFile(temp, JSON.stringify(state, null, 2));
      await fs.rename(temp, file);
    });

    writes = next.catch(() => {});
    return next;
  }

  return {
    kind: "local-json",
    location: file,

    async init() {
      await load();
    },

    events: {
      async all() {
        await load();
        return state.events.slice().sort(byTimeDesc).map(copy);
      },
      async get(id) {
        await load();
        return copy(state.events.find(event => event.id === id) || null);
      },
      async insert(doc) {
        await load();
        if (state.events.some(event => event.id === doc.id)) {
          throw new DuplicateIdError(doc.id);
        }
        state.events.push(copy(doc));
        await persist();
        return copy(doc);
      },
      async clear() {
        await load();
        const deleted = state.events.length;
        state.events = [];
        await persist();
        return deleted;
      }
    },

    actions: {
      async all() {
        await load();
        return state.actions.map(copy);
      },
      async upsert(record) {
        await load();
        const index = state.actions.findIndex(item => item.eventId === record.eventId);

        if (index === -1) state.actions.push(copy(record));
        else state.actions[index] = copy(record);

        await persist();
        return copy(record);
      },
      async clear() {
        await load();
        const deleted = state.actions.length;
        state.actions = [];
        await persist();
        return deleted;
      }
    },

    audit: {
      async all(limit = 200, offset = 0, kind = null) {
        await load();
        return state.audit
          .filter(entry => !kind || entry.kind === kind)
          .sort(byTimeDesc)
          .slice(offset, offset + limit)
          .map(copy);
      },
      async forEvent(eventId) {
        await load();
        return state.audit
          .filter(entry => entry.eventId === eventId)
          .sort((a, b) => Date.parse(a.time || 0) - Date.parse(b.time || 0))
          .map(copy);
      },
      async count(kind = null) {
        await load();
        return state.audit.filter(entry => !kind || entry.kind === kind).length;
      },
      async append(record) {
        await load();
        state.audit.push(copy(record));
        await persist();
        return copy(record);
      },
      async clear() {
        await load();
        const deleted = state.audit.length;
        state.audit = [];
        await persist();
        return deleted;
      }
    },

    devices: {
      async all() {
        await load();
        return state.devices
          .map(copy)
          .sort((a, b) => Date.parse(b.lastSeen || 0) - Date.parse(a.lastSeen || 0));
      },
      async get(id) {
        await load();
        return copy(state.devices.find(device => device.id === id) || null);
      },
      async upsert(record) {
        await load();
        const index = state.devices.findIndex(device => device.id === record.id);

        if (index === -1) state.devices.push(copy(record));
        else state.devices[index] = copy(record);

        await persist();
        return copy(record);
      },
      async remove(id) {
        await load();
        const index = state.devices.findIndex(device => device.id === id);
        if (index === -1) return false;
        state.devices.splice(index, 1);
        await persist();
        return true;
      },
      async clear() {
        await load();
        const deleted = state.devices.length;
        state.devices = [];
        await persist();
        return deleted;
      }
    },

    scans: {
      async all(limit = 50) {
        await load();
        return state.scans
          .slice()
          .sort((a, b) => Date.parse(b.startedAt || 0) - Date.parse(a.startedAt || 0))
          .slice(0, limit)
          .map(copy);
      },
      async get(id) {
        await load();
        return copy(state.scans.find(scan => scan.id === id) || null);
      },
      async upsert(record) {
        await load();
        const index = state.scans.findIndex(scan => scan.id === record.id);

        if (index === -1) state.scans.push(copy(record));
        else state.scans[index] = copy(record);

        const drop = new Set(scanIdsToDrop(state.scans, SCAN_HISTORY_LIMIT));
        if (drop.size) state.scans = state.scans.filter(scan => !drop.has(scan.id));

        await persist();
        return copy(record);
      },
      async prune(max = SCAN_HISTORY_LIMIT) {
        await load();
        const drop = new Set(scanIdsToDrop(state.scans, max));
        if (!drop.size) return 0;
        state.scans = state.scans.filter(scan => !drop.has(scan.id));
        await persist();
        return drop.size;
      },
      async remove(id) {
        await load();
        const index = state.scans.findIndex(scan => scan.id === id);
        if (index === -1) return false;
        state.scans.splice(index, 1);
        await persist();
        return true;
      },
      async clear() {
        await load();
        const deleted = state.scans.length;
        state.scans = [];
        await persist();
        return deleted;
      }
    },

    shieldAlerts: {
      async all(limit = SHIELD_ALERT_LIMIT) {
        await load();
        return state.shieldAlerts
          .slice()
          .sort((a, b) => Date.parse(b.startedAt || 0) - Date.parse(a.startedAt || 0))
          .slice(0, limit)
          .map(copy);
      },
      async get(id) {
        await load();
        return copy(state.shieldAlerts.find(alert => alert.id === id) || null);
      },
      async upsert(record) {
        await load();
        const index = state.shieldAlerts.findIndex(alert => alert.id === record.id);

        if (index === -1) state.shieldAlerts.push(copy(record));
        else state.shieldAlerts[index] = copy(record);

        await persist();
        return copy(record);
      },
      // Keeps only the newest `max` alerts. Returns how many were removed.
      async prune(max = SHIELD_ALERT_LIMIT) {
        await load();
        if (state.shieldAlerts.length <= max) return 0;

        const keep = new Set(
          state.shieldAlerts
            .slice()
            .sort((a, b) => Date.parse(b.startedAt || 0) - Date.parse(a.startedAt || 0))
            .slice(0, max)
            .map(alert => alert.id)
        );
        const before = state.shieldAlerts.length;

        state.shieldAlerts = state.shieldAlerts.filter(alert => keep.has(alert.id));
        await persist();
        return before - state.shieldAlerts.length;
      },
      async clear() {
        await load();
        const deleted = state.shieldAlerts.length;
        state.shieldAlerts = [];
        await persist();
        return deleted;
      }
    },

    usbEvents: {
      async all(limit = USB_EVENT_LIMIT) {
        await load();
        return state.usbEvents
          .slice()
          .sort((a, b) => Date.parse(b.startedAt || 0) - Date.parse(a.startedAt || 0))
          .slice(0, limit)
          .map(copy);
      },
      async get(id) {
        await load();
        return copy(state.usbEvents.find(event => event.id === id) || null);
      },
      async upsert(record) {
        await load();
        const index = state.usbEvents.findIndex(event => event.id === record.id);

        if (index === -1) state.usbEvents.push(copy(record));
        else state.usbEvents[index] = copy(record);

        await persist();
        return copy(record);
      },
      // Keeps only the newest `max` alerts. Returns how many were removed.
      async prune(max = USB_EVENT_LIMIT) {
        await load();
        if (state.usbEvents.length <= max) return 0;

        const keep = new Set(
          state.usbEvents
            .slice()
            .sort((a, b) => Date.parse(b.startedAt || 0) - Date.parse(a.startedAt || 0))
            .slice(0, max)
            .map(event => event.id)
        );
        const before = state.usbEvents.length;

        state.usbEvents = state.usbEvents.filter(event => keep.has(event.id));
        await persist();
        return before - state.usbEvents.length;
      },
      async clear() {
        await load();
        const deleted = state.usbEvents.length;
        state.usbEvents = [];
        await persist();
        return deleted;
      }
    },

    webEvents: {
      async all(limit = WEB_EVENT_LIMIT) {
        await load();
        return state.webEvents
          .slice()
          .sort((a, b) => Date.parse(b.startedAt || 0) - Date.parse(a.startedAt || 0))
          .slice(0, limit)
          .map(copy);
      },
      async get(id) {
        await load();
        return copy(state.webEvents.find(event => event.id === id) || null);
      },
      async upsert(record) {
        await load();
        const index = state.webEvents.findIndex(event => event.id === record.id);

        if (index === -1) state.webEvents.push(copy(record));
        else state.webEvents[index] = copy(record);

        await persist();
        return copy(record);
      },
      // Keeps only the newest `max` alerts. Returns how many were removed.
      async prune(max = WEB_EVENT_LIMIT) {
        await load();
        if (state.webEvents.length <= max) return 0;

        const keep = new Set(
          state.webEvents
            .slice()
            .sort((a, b) => Date.parse(b.startedAt || 0) - Date.parse(a.startedAt || 0))
            .slice(0, max)
            .map(event => event.id)
        );
        const before = state.webEvents.length;

        state.webEvents = state.webEvents.filter(event => keep.has(event.id));
        await persist();
        return before - state.webEvents.length;
      },
      async clear() {
        await load();
        const deleted = state.webEvents.length;
        state.webEvents = [];
        await persist();
        return deleted;
      }
    },

    networkEvents: {
      async all(limit = NETWORK_EVENT_LIMIT) {
        await load();
        return state.networkEvents
          .slice()
          .sort((a, b) => Date.parse(b.startedAt || 0) - Date.parse(a.startedAt || 0))
          .slice(0, limit)
          .map(copy);
      },
      async get(id) {
        await load();
        return copy(state.networkEvents.find(event => event.id === id) || null);
      },
      async upsert(record) {
        await load();
        const index = state.networkEvents.findIndex(event => event.id === record.id);

        if (index === -1) state.networkEvents.push(copy(record));
        else state.networkEvents[index] = copy(record);

        await persist();
        return copy(record);
      },
      // Keeps only the newest `max` alerts. Returns how many were removed.
      async prune(max = NETWORK_EVENT_LIMIT) {
        await load();
        if (state.networkEvents.length <= max) return 0;

        const keep = new Set(
          state.networkEvents
            .slice()
            .sort((a, b) => Date.parse(b.startedAt || 0) - Date.parse(a.startedAt || 0))
            .slice(0, max)
            .map(event => event.id)
        );
        const before = state.networkEvents.length;

        state.networkEvents = state.networkEvents.filter(event => keep.has(event.id));
        await persist();
        return before - state.networkEvents.length;
      },
      async clear() {
        await load();
        const deleted = state.networkEvents.length;
        state.networkEvents = [];
        await persist();
        return deleted;
      }
    },

    fullScans: {
      async all(limit = FULL_SCAN_LIMIT) {
        await load();
        return state.fullScans
          .slice()
          .sort((a, b) => Date.parse(b.startedAt || 0) - Date.parse(a.startedAt || 0))
          .slice(0, limit)
          .map(copy);
      },
      async get(id) {
        await load();
        return copy(state.fullScans.find(scan => scan.id === id) || null);
      },
      async upsert(record) {
        await load();
        const saved = trimFullScan(record);
        const index = state.fullScans.findIndex(scan => scan.id === saved.id);

        if (index === -1) state.fullScans.push(copy(saved));
        else state.fullScans[index] = copy(saved);

        const keep = new Set(
          state.fullScans
            .slice()
            .sort((a, b) => Date.parse(b.startedAt || 0) - Date.parse(a.startedAt || 0))
            .slice(0, FULL_SCAN_LIMIT)
            .map(scan => scan.id)
        );
        state.fullScans = state.fullScans.filter(scan => keep.has(scan.id));

        await persist();
        return copy(saved);
      },
      async prune(max = FULL_SCAN_LIMIT) {
        await load();
        if (state.fullScans.length <= max) return 0;
        const keep = new Set(
          state.fullScans
            .slice()
            .sort((a, b) => Date.parse(b.startedAt || 0) - Date.parse(a.startedAt || 0))
            .slice(0, max)
            .map(scan => scan.id)
        );
        const before = state.fullScans.length;
        state.fullScans = state.fullScans.filter(scan => keep.has(scan.id));
        await persist();
        return before - state.fullScans.length;
      },
      async clear() {
        await load();
        const deleted = state.fullScans.length;
        state.fullScans = [];
        await persist();
        return deleted;
      }
    },

    quarantine: {
      async all() {
        await load();
        return state.quarantine
          .slice()
          .sort((a, b) => Date.parse(b.quarantinedAt || 0) - Date.parse(a.quarantinedAt || 0))
          .map(copy);
      },
      async get(id) {
        await load();
        return copy(state.quarantine.find(item => item.id === id) || null);
      },
      async upsert(record) {
        await load();
        const index = state.quarantine.findIndex(item => item.id === record.id);

        if (index === -1) state.quarantine.push(copy(record));
        else state.quarantine[index] = copy(record);

        await persist();
        return copy(record);
      },
      async remove(id) {
        await load();
        const index = state.quarantine.findIndex(item => item.id === id);
        if (index === -1) return false;
        state.quarantine.splice(index, 1);
        await persist();
        return true;
      },
      async clear() {
        await load();
        const deleted = state.quarantine.length;
        state.quarantine = [];
        await persist();
        return deleted;
      }
    },

    settings: {
      async get() {
        await load();
        return copy(state.settings);
      },
      async save(patch) {
        await load();
        state.settings = deepMerge(state.settings, copy(patch));
        await persist();
        return copy(state.settings);
      },
      async clear() {
        await load();
        state.settings = {};
        await persist();
        return true;
      }
    },

    users: {
      async all() {
        await load();
        return state.users
          .slice()
          .sort((a, b) => Date.parse(a.createdAt || 0) - Date.parse(b.createdAt || 0))
          .map(copy);
      },
      async get(id) {
        await load();
        return copy(state.users.find(user => user.id === id) || null);
      },
      async find(email) {
        await load();
        return copy(state.users.find(user => user.email === email) || null);
      },
      async findByLogin(identifier) {
        await load();
        const needle = String(identifier || "").trim().toLowerCase();
        if (!needle) return null;
        return copy(
          state.users.find(
            user => user.email === needle || (user.usernameLower || "").toLowerCase() === needle
          ) || null
        );
      },
      async count() {
        await load();
        return state.users.length;
      },
      async insert(user) {
        await load();
        if (state.users.some(existing => existing.id === user.id)) {
          throw new DuplicateIdError(user.id);
        }
        if (state.users.some(existing => existing.email === user.email)) {
          throw new DuplicateEmailError(user.email);
        }
        if (user.usernameLower && state.users.some(existing => existing.usernameLower === user.usernameLower)) {
          throw new DuplicateUsernameError(user.username);
        }
        state.users.push(copy(user));
        await persist();
        return copy(user);
      },
      async update(id, patch) {
        await load();
        const index = state.users.findIndex(user => user.id === id);
        if (index === -1) return null;
        state.users[index] = { ...state.users[index], ...copy(patch) };
        await persist();
        return copy(state.users[index]);
      },
      async remove(id) {
        await load();
        const index = state.users.findIndex(user => user.id === id);
        if (index === -1) return false;
        state.users.splice(index, 1);
        await persist();
        return true;
      },
      async clear() {
        await load();
        const deleted = state.users.length;
        state.users = [];
        await persist();
        return deleted;
      }
    },

    sessions: {
      async get(id) {
        await load();
        return copy(state.sessions.find(session => session.id === id) || null);
      },
      async findByToken(tokenHash) {
        await load();
        return copy(state.sessions.find(session => session.tokenHash === tokenHash) || null);
      },
      async count() {
        await load();
        return state.sessions.length;
      },
      async insert(session) {
        await load();
        state.sessions.push(copy(session));
        await persist();
        return copy(session);
      },
      async update(id, patch) {
        await load();
        const index = state.sessions.findIndex(session => session.id === id);
        if (index === -1) return null;
        state.sessions[index] = { ...state.sessions[index], ...copy(patch) };
        await persist();
        return copy(state.sessions[index]);
      },
      async remove(id) {
        await load();
        const index = state.sessions.findIndex(session => session.id === id);
        if (index === -1) return false;
        state.sessions.splice(index, 1);
        await persist();
        return true;
      },
      async removeForUser(userId, exceptId = null) {
        await load();
        const before = state.sessions.length;
        state.sessions = state.sessions.filter(
          session => session.userId !== userId || (exceptId && session.id === exceptId)
        );
        const removed = before - state.sessions.length;
        if (removed) await persist();
        return removed;
      },
      async removeExpired(nowIso) {
        await load();
        const before = state.sessions.length;
        state.sessions = state.sessions.filter(
          session => Date.parse(session.expiresAt || 0) > Date.parse(nowIso)
        );
        const removed = before - state.sessions.length;
        if (removed) await persist();
        return removed;
      },
      async clear() {
        await load();
        const deleted = state.sessions.length;
        state.sessions = [];
        await persist();
        return deleted;
      }
    },

    async close() {}
  };
}

function createMongoStore(uri) {
  const { MongoClient } = require("mongodb");
  let client;
  let events;
  let actions;
  let audit;
  let devices;
  let scans;
  let fullScans;
  let quarantine;
  let shieldAlerts;
  let usbEvents;
  let webEvents;
  let networkEvents;
  let settings;
  let users;
  let sessions;

  return {
    kind: "mongodb",
    location: "MongoDB Atlas",

    async init() {
      client = new MongoClient(uri, {
        appName: "CampusShield",
        serverSelectionTimeoutMS: 12000
      });

      await client.connect();

      const db = client.db();
      events = db.collection("events");
      actions = db.collection("actions");
      audit = db.collection("audit");
      devices = db.collection("devices");
      scans = db.collection("scans");
      quarantine = db.collection("quarantine");
      fullScans = db.collection("fullScans");
      shieldAlerts = db.collection("shieldAlerts");
      usbEvents = db.collection("usbEvents");
      webEvents = db.collection("webEvents");
      networkEvents = db.collection("networkEvents");
      settings = db.collection("settings");
      users = db.collection("users");
      sessions = db.collection("sessions");

      await Promise.all([
        events.createIndex({ id: 1 }, { unique: true }),
        actions.createIndex({ eventId: 1 }, { unique: true }),
        audit.createIndex({ time: -1 }),
        devices.createIndex({ id: 1 }, { unique: true }),
        devices.createIndex({ lastSeen: -1 }),
        scans.createIndex({ id: 1 }, { unique: true }),
        scans.createIndex({ startedAt: -1 }),
        fullScans.createIndex({ id: 1 }, { unique: true }),
        fullScans.createIndex({ startedAt: -1 }),
        quarantine.createIndex({ id: 1 }, { unique: true }),
        quarantine.createIndex({ quarantinedAt: -1 }),
        shieldAlerts.createIndex({ id: 1 }, { unique: true }),
        shieldAlerts.createIndex({ status: 1 }),
        shieldAlerts.createIndex({ startedAt: -1 }),
        usbEvents.createIndex({ id: 1 }, { unique: true }),
        usbEvents.createIndex({ status: 1 }),
        usbEvents.createIndex({ startedAt: -1 }),
        webEvents.createIndex({ id: 1 }, { unique: true }),
        webEvents.createIndex({ status: 1 }),
        webEvents.createIndex({ startedAt: -1 }),
        networkEvents.createIndex({ id: 1 }, { unique: true }),
        networkEvents.createIndex({ status: 1 }),
        networkEvents.createIndex({ startedAt: -1 }),
        users.createIndex({ id: 1 }, { unique: true }),
        users.createIndex({ email: 1 }, { unique: true }),
        users.createIndex({ usernameLower: 1 }, { unique: true, sparse: true }),
        sessions.createIndex({ id: 1 }, { unique: true }),
        sessions.createIndex({ tokenHash: 1 }, { unique: true }),
        sessions.createIndex({ userId: 1 }),
        sessions.createIndex({ expiresAt: 1 })
      ]);
    },

    events: {
      async all() {
        return events.find({}).sort({ time: -1 }).toArray();
      },
      async get(id) {
        return events.findOne({ id });
      },
      async insert(doc) {
        await events.insertOne(doc);
        return doc;
      },
      async clear() {
        const result = await events.deleteMany({});
        return result.deletedCount;
      }
    },

    actions: {
      async all() {
        return actions.find({}).toArray();
      },
      async upsert(record) {
        await actions.updateOne(
          { eventId: record.eventId },
          { $set: record },
          { upsert: true }
        );
        return record;
      },
      async clear() {
        const result = await actions.deleteMany({});
        return result.deletedCount;
      }
    },

    audit: {
      async all(limit = 200, offset = 0, kind = null) {
        const filter = kind ? { kind } : {};
        return audit
          .find(filter)
          .sort({ time: -1 })
          .skip(offset)
          .limit(limit)
          .toArray();
      },
      async forEvent(eventId) {
        return audit.find({ eventId }).sort({ time: 1 }).toArray();
      },
      async count(kind = null) {
        return audit.countDocuments(kind ? { kind } : {});
      },
      async append(record) {
        await audit.insertOne(record);
        return record;
      },
      async clear() {
        const result = await audit.deleteMany({});
        return result.deletedCount;
      }
    },

    devices: {
      async all() {
        return devices.find({}).sort({ lastSeen: -1 }).toArray();
      },
      async get(id) {
        return devices.findOne({ id });
      },
      async upsert(record) {
        await devices.updateOne(
          { id: record.id },
          { $set: record },
          { upsert: true }
        );
        return record;
      },
      async remove(id) {
        const result = await devices.deleteOne({ id });
        return result.deletedCount > 0;
      },
      async clear() {
        const result = await devices.deleteMany({});
        return result.deletedCount;
      }
    },

    scans: {
      async all(limit = 50) {
        return scans.find({}, { projection: { _id: 0 } }).sort({ startedAt: -1 }).limit(limit).toArray();
      },
      async get(id) {
        return scans.findOne({ id }, { projection: { _id: 0 } });
      },
      async upsert(record) {
        await scans.updateOne(
          { id: record.id },
          { $set: record },
          { upsert: true }
        );
        await this.prune(SCAN_HISTORY_LIMIT);
        return record;
      },
      async prune(max = SCAN_HISTORY_LIMIT) {
        const all = await scans.find({}, { projection: { _id: 0, id: 1, startedAt: 1, status: 1 } }).toArray();
        const drop = scanIdsToDrop(all, max);
        if (!drop.length) return 0;
        const result = await scans.deleteMany({ id: { $in: drop } });
        return result.deletedCount;
      },
      async remove(id) {
        const result = await scans.deleteOne({ id });
        return result.deletedCount > 0;
      },
      async clear() {
        const result = await scans.deleteMany({});
        return result.deletedCount;
      }
    },

    shieldAlerts: {
      async all(limit = SHIELD_ALERT_LIMIT) {
        return shieldAlerts.find({}, { projection: { _id: 0 } }).sort({ startedAt: -1 }).limit(limit).toArray();
      },
      async get(id) {
        return shieldAlerts.findOne({ id }, { projection: { _id: 0 } });
      },
      async upsert(record) {
        await shieldAlerts.updateOne({ id: record.id }, { $set: record }, { upsert: true });
        return record;
      },
      // Keeps only the newest `max` alerts. Returns how many were removed.
      async prune(max = SHIELD_ALERT_LIMIT) {
        const stale = await shieldAlerts
          .find({}, { projection: { _id: 0, id: 1 } })
          .sort({ startedAt: -1 })
          .skip(max)
          .toArray();

        if (!stale.length) return 0;

        const result = await shieldAlerts.deleteMany({ id: { $in: stale.map(alert => alert.id) } });
        return result.deletedCount;
      },
      async clear() {
        const result = await shieldAlerts.deleteMany({});
        return result.deletedCount;
      }
    },

    usbEvents: {
      async all(limit = USB_EVENT_LIMIT) {
        return usbEvents.find({}, { projection: { _id: 0 } }).sort({ startedAt: -1 }).limit(limit).toArray();
      },
      async get(id) {
        return usbEvents.findOne({ id }, { projection: { _id: 0 } });
      },
      async upsert(record) {
        await usbEvents.updateOne({ id: record.id }, { $set: record }, { upsert: true });
        return record;
      },
      // Keeps only the newest `max` alerts. Returns how many were removed.
      async prune(max = USB_EVENT_LIMIT) {
        const stale = await usbEvents
          .find({}, { projection: { _id: 0, id: 1 } })
          .sort({ startedAt: -1 })
          .skip(max)
          .toArray();

        if (!stale.length) return 0;

        const result = await usbEvents.deleteMany({ id: { $in: stale.map(event => event.id) } });
        return result.deletedCount;
      },
      async clear() {
        const result = await usbEvents.deleteMany({});
        return result.deletedCount;
      }
    },

    webEvents: {
      async all(limit = WEB_EVENT_LIMIT) {
        return webEvents.find({}, { projection: { _id: 0 } }).sort({ startedAt: -1 }).limit(limit).toArray();
      },
      async get(id) {
        return webEvents.findOne({ id }, { projection: { _id: 0 } });
      },
      async upsert(record) {
        await webEvents.updateOne({ id: record.id }, { $set: record }, { upsert: true });
        return record;
      },
      // Keeps only the newest `max` alerts. Returns how many were removed.
      async prune(max = WEB_EVENT_LIMIT) {
        const stale = await webEvents
          .find({}, { projection: { _id: 0, id: 1 } })
          .sort({ startedAt: -1 })
          .skip(max)
          .toArray();

        if (!stale.length) return 0;

        const result = await webEvents.deleteMany({ id: { $in: stale.map(event => event.id) } });
        return result.deletedCount;
      },
      async clear() {
        const result = await webEvents.deleteMany({});
        return result.deletedCount;
      }
    },

    networkEvents: {
      async all(limit = NETWORK_EVENT_LIMIT) {
        return networkEvents.find({}, { projection: { _id: 0 } }).sort({ startedAt: -1 }).limit(limit).toArray();
      },
      async get(id) {
        return networkEvents.findOne({ id }, { projection: { _id: 0 } });
      },
      async upsert(record) {
        await networkEvents.updateOne({ id: record.id }, { $set: record }, { upsert: true });
        return record;
      },
      // Keeps only the newest `max` alerts. Returns how many were removed.
      async prune(max = NETWORK_EVENT_LIMIT) {
        const stale = await networkEvents
          .find({}, { projection: { _id: 0, id: 1 } })
          .sort({ startedAt: -1 })
          .skip(max)
          .toArray();

        if (!stale.length) return 0;

        const result = await networkEvents.deleteMany({ id: { $in: stale.map(event => event.id) } });
        return result.deletedCount;
      },
      async clear() {
        const result = await networkEvents.deleteMany({});
        return result.deletedCount;
      }
    },

    fullScans: {
      async all(limit = FULL_SCAN_LIMIT) {
        return fullScans.find({}, { projection: { _id: 0 } }).sort({ startedAt: -1 }).limit(limit).toArray();
      },
      async get(id) {
        return fullScans.findOne({ id }, { projection: { _id: 0 } });
      },
      async upsert(record) {
        const saved = trimFullScan(record);
        await fullScans.updateOne({ id: saved.id }, { $set: saved }, { upsert: true });
        await this.prune(FULL_SCAN_LIMIT);
        return saved;
      },
      async prune(max = FULL_SCAN_LIMIT) {
        const stale = await fullScans
          .find({}, { projection: { _id: 0, id: 1 } })
          .sort({ startedAt: -1 })
          .skip(max)
          .toArray();

        if (!stale.length) return 0;

        const result = await fullScans.deleteMany({ id: { $in: stale.map(scan => scan.id) } });
        return result.deletedCount;
      },
      async clear() {
        const result = await fullScans.deleteMany({});
        return result.deletedCount;
      }
    },

    quarantine: {
      async all() {
        return quarantine.find({}, { projection: { _id: 0 } }).sort({ quarantinedAt: -1 }).toArray();
      },
      async get(id) {
        return quarantine.findOne({ id }, { projection: { _id: 0 } });
      },
      async upsert(record) {
        await quarantine.updateOne(
          { id: record.id },
          { $set: record },
          { upsert: true }
        );
        return record;
      },
      async remove(id) {
        const result = await quarantine.deleteOne({ id });
        return result.deletedCount > 0;
      },
      async clear() {
        const result = await quarantine.deleteMany({});
        return result.deletedCount;
      }
    },

    settings: {
      async get() {
        const doc = await settings.findOne({ _id: "scanner" });
        if (!doc) return {};
        const { _id, ...rest } = doc;
        return rest;
      },
      async save(patch) {
        await settings.updateOne(
          { _id: "scanner" },
          { $set: flattenPatch(patch) },
          { upsert: true }
        );
        return this.get();
      },
      async clear() {
        await settings.deleteOne({ _id: "scanner" });
        return true;
      }
    },

    users: {
      async all() {
        return users.find({}).sort({ createdAt: 1 }).toArray();
      },
      async get(id) {
        return users.findOne({ id });
      },
      async find(email) {
        return users.findOne({ email });
      },
      async findByLogin(identifier) {
        const needle = String(identifier || "").trim().toLowerCase();
        if (!needle) return null;
        return users.findOne({ $or: [{ email: needle }, { usernameLower: needle }] });
      },
      async count() {
        return users.countDocuments({});
      },
      async insert(user) {
        try {
          await users.insertOne(user);
        } catch (error) {
          if (error.code === 11000 && /username/i.test(String(error.message))) {
            throw new DuplicateUsernameError(user.username);
          }
          if (error.code === 11000 && /email/.test(String(error.message))) {
            throw new DuplicateEmailError(user.email);
          }
          throw error;
        }
        return user;
      },
      async update(id, patch) {
        const result = await users.findOneAndUpdate(
          { id },
          { $set: flattenPatch(patch) },
          { returnDocument: "after" }
        );
        return result || null;
      },
      async remove(id) {
        const result = await users.deleteOne({ id });
        return result.deletedCount > 0;
      },
      async clear() {
        const result = await users.deleteMany({});
        return result.deletedCount;
      }
    },

    sessions: {
      async get(id) {
        return sessions.findOne({ id });
      },
      async findByToken(tokenHash) {
        return sessions.findOne({ tokenHash });
      },
      async count() {
        return sessions.countDocuments({});
      },
      async insert(session) {
        await sessions.insertOne(session);
        return session;
      },
      async update(id, patch) {
        const result = await sessions.findOneAndUpdate(
          { id },
          { $set: flattenPatch(patch) },
          { returnDocument: "after" }
        );
        return result || null;
      },
      async remove(id) {
        const result = await sessions.deleteOne({ id });
        return result.deletedCount > 0;
      },
      async removeForUser(userId, exceptId = null) {
        const filter = exceptId ? { userId, id: { $ne: exceptId } } : { userId };
        const result = await sessions.deleteMany(filter);
        return result.deletedCount;
      },
      async removeExpired(nowIso) {
        const result = await sessions.deleteMany({ expiresAt: { $lte: nowIso } });
        return result.deletedCount;
      },
      async clear() {
        const result = await sessions.deleteMany({});
        return result.deletedCount;
      }
    },

    async close() {
      if (client) await client.close();
    }
  };
}

module.exports = { createStore, deepMerge, flattenPatch, DuplicateIdError, DuplicateEmailError, DuplicateUsernameError };
