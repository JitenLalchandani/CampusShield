"use strict";

// Network & firewall monitor settings. Off by default. A missing or damaged stored value falls back
// to defaults, one field at a time. Every field is checked: nothing from a request reaches a command.

const { httpError } = require("../shield/config");

const BURST_BOUNDS = { min: 10, max: 500 };
const INTERVAL_BOUNDS = { min: 5, max: 1440 };
const MAX_IGNORED = 50;
const PROCESS_NAME = /^[A-Za-z0-9._+() -]{1,64}$/;
const KEYS = new Set(["enabled", "outbound", "burstThreshold", "intervalMinutes", "ignoredProcesses"]);

function defaultSettings() {
  return { enabled: false, outbound: true, burstThreshold: 60, intervalMinutes: 0, ignoredProcesses: [] };
}

function cleanProcesses(value, strict) {
  if (!Array.isArray(value)) {
    if (strict) throw httpError("ignoredProcesses must be a list of process names.", 400);
    return [];
  }

  const out = [];

  for (const item of value) {
    const name = typeof item === "string" ? item.trim() : "";

    if (!PROCESS_NAME.test(name)) {
      if (strict) throw httpError(`"${String(item).slice(0, 40)}" is not a valid process name.`, 400);
      continue;
    }

    if (!out.some(existing => existing.toLowerCase() === name.toLowerCase())) out.push(name);
  }

  if (out.length > MAX_IGNORED) {
    if (strict) throw httpError(`ignoredProcesses can hold at most ${MAX_IGNORED} names.`, 400);
    return out.slice(0, MAX_IGNORED);
  }

  return out;
}

const validInterval = value => Number.isInteger(value) && (value === 0 || (value >= INTERVAL_BOUNDS.min && value <= INTERVAL_BOUNDS.max));
const validBurst = value => Number.isInteger(value) && value >= BURST_BOUNDS.min && value <= BURST_BOUNDS.max;

function applySettingsPatch(current, patch) {
  if (!patch || typeof patch !== "object" || Array.isArray(patch)) throw httpError("Send a JSON object of settings to change.", 400);

  for (const key of Object.keys(patch)) {
    if (!KEYS.has(key)) throw httpError(`Unknown setting: ${key}.`, 400);
  }

  const next = { ...current, ignoredProcesses: [...current.ignoredProcesses] };

  for (const key of ["enabled", "outbound"]) {
    if (patch[key] === undefined) continue;
    if (typeof patch[key] !== "boolean") throw httpError(`${key} must be true or false.`, 400);
    next[key] = patch[key];
  }

  if (patch.burstThreshold !== undefined) {
    if (!validBurst(patch.burstThreshold)) throw httpError(`burstThreshold must be a whole number from ${BURST_BOUNDS.min} to ${BURST_BOUNDS.max}.`, 400);
    next.burstThreshold = patch.burstThreshold;
  }

  if (patch.intervalMinutes !== undefined) {
    if (!validInterval(patch.intervalMinutes)) {
      throw httpError(`intervalMinutes must be 0 (manual only) or a whole number from ${INTERVAL_BOUNDS.min} to ${INTERVAL_BOUNDS.max}.`, 400);
    }
    next.intervalMinutes = patch.intervalMinutes;
  }

  if (patch.ignoredProcesses !== undefined) next.ignoredProcesses = cleanProcesses(patch.ignoredProcesses, true);

  return next;
}

function normalizeStored(stored) {
  const base = defaultSettings();
  if (!stored || typeof stored !== "object" || Array.isArray(stored)) return base;

  return {
    enabled: typeof stored.enabled === "boolean" ? stored.enabled : base.enabled,
    outbound: typeof stored.outbound === "boolean" ? stored.outbound : base.outbound,
    burstThreshold: validBurst(stored.burstThreshold) ? stored.burstThreshold : base.burstThreshold,
    intervalMinutes: validInterval(stored.intervalMinutes) ? stored.intervalMinutes : base.intervalMinutes,
    ignoredProcesses: cleanProcesses(stored.ignoredProcesses, false)
  };
}

module.exports = { BURST_BOUNDS, INTERVAL_BOUNDS, MAX_IGNORED, defaultSettings, applySettingsPatch, normalizeStored };
