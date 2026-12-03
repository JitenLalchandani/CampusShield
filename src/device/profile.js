"use strict";

// Which kind of device a person says they are protecting, and what CampusShield can honestly do for
// it. The server can only inspect the computer it runs on, so desktop types get native scans, and
// phone types get guided checks that say plainly what cannot be read from here.

const DEVICE_TYPES = Object.freeze(["macos", "windows", "linux", "android", "ios"]);
const DESKTOP_TYPES = Object.freeze(["macos", "windows", "linux"]);
const NAME_MAX = 60;

const LABELS = Object.freeze({
  macos: "Mac",
  windows: "Windows PC",
  linux: "Linux computer",
  android: "Android phone",
  ios: "iPhone or iPad"
});

const PLATFORM_TO_TYPE = Object.freeze({ darwin: "macos", win32: "windows", linux: "linux" });

function deviceError(message, statusCode = 400) {
  return Object.assign(new Error(message), { statusCode });
}

// Maps a Node platform name to a device type. Unknown platforms return null, never a guess.
function typeForPlatform(platform) {
  return PLATFORM_TO_TYPE[platform] || null;
}

function isDesktop(deviceType) {
  return DESKTOP_TYPES.includes(deviceType);
}

// Strict: used when a request sets a device type.
function validateDeviceType(raw) {
  const value = String(raw ?? "").trim().toLowerCase();

  if (!DEVICE_TYPES.includes(value)) {
    throw deviceError(`Choose a device type: ${DEVICE_TYPES.join(", ")}.`);
  }

  return value;
}

// Lenient: used when reading stored values. Anything unknown becomes null.
function normalizeDeviceType(raw) {
  const value = String(raw ?? "").trim().toLowerCase();
  return DEVICE_TYPES.includes(value) ? value : null;
}

function normalizeDeviceName(raw) {
  if (raw === undefined || raw === null) return null;
  const name = String(raw).replace(/[\u0000-\u001f\u007f]/g, " ").trim().replace(/\s+/g, " ").slice(0, NAME_MAX);
  return name || null;
}

// Pulls device fields out of a request body. Both are optional; a present but invalid type is a 400.
function readDeviceFields(body) {
  const fields = {};

  if (body && body.deviceType !== undefined && body.deviceType !== null && body.deviceType !== "") {
    fields.deviceType = validateDeviceType(body.deviceType);
  }

  if (body && body.deviceName !== undefined) {
    fields.deviceName = normalizeDeviceName(body.deviceName);
  }

  return fields;
}

const DESKTOP_POSTURE = Object.freeze({
  macos: ["FileVault", "System Integrity Protection", "Gatekeeper", "Firewall", "OS updates"],
  windows: ["BitLocker", "Microsoft Defender", "Windows Firewall", "Windows updates"],
  linux: ["Firewall (ufw or firewalld)", "Home folder permissions", "SSH key permissions"]
});

// What the selected device type lets CampusShield do. This is shown in the UI and used by the scan
// orchestrator, so the two never disagree.
function capabilitiesFor(deviceType) {
  const type = normalizeDeviceType(deviceType);

  if (!type) return null;

  if (isDesktop(type)) {
    return {
      deviceType: type,
      label: LABELS[type],
      family: "desktop",
      scanModes: ["quick", "full"],
      native: true,
      fileScan: true,
      processAudit: true,
      networkAudit: true,
      postureChecks: DESKTOP_POSTURE[type],
      remediation: ["quarantine", "delete", "kill_process", "dismiss"],
      note: "Scans run on the computer CampusShield is running on."
    };
  }

  return {
    deviceType: type,
    label: LABELS[type],
    family: "mobile",
    scanModes: ["guided"],
    native: false,
    fileScan: false,
    processAudit: false,
    networkAudit: false,
    postureChecks: [],
    remediation: type === "android" ? ["uninstall", "settings_guide", "dismiss"] : ["settings_guide", "dismiss"],
    note:
      type === "android"
        ? "CampusShield cannot read an Android phone from here. It gives guided checks and tools you run on the phone."
        : "iOS keeps apps in a sandbox, so CampusShield cannot read an iPhone or iPad from here. It gives guided checks and tools you run on the device."
  };
}

// Best guess from a browser User-Agent. Android is tested first because its UA also says Linux.
function detectFromUserAgent(userAgent) {
  const ua = String(userAgent || "");

  if (/Android/i.test(ua)) return "android";
  if (/iPhone|iPad|iPod/i.test(ua)) return "ios";
  if (/Windows/i.test(ua)) return "windows";
  if (/Macintosh|Mac OS X/i.test(ua)) return "macos";
  if (/Linux|X11|CrOS/i.test(ua)) return "linux";
  return null;
}

function publicDevice(source = {}) {
  return {
    deviceType: normalizeDeviceType(source.deviceType),
    deviceName: normalizeDeviceName(source.deviceName)
  };
}

module.exports = {
  DEVICE_TYPES,
  DESKTOP_TYPES,
  LABELS,
  capabilitiesFor,
  detectFromUserAgent,
  isDesktop,
  normalizeDeviceName,
  normalizeDeviceType,
  publicDevice,
  readDeviceFields,
  typeForPlatform,
  validateDeviceType
};
