// Device type helpers shared by the sign-in form, the header badge and the device scan view.

import { api } from "./api.js";
import { esc } from "./ui.js";

export const DEVICE_OPTIONS = [
  { value: "macos", label: "Mac (macOS)" },
  { value: "windows", label: "Windows PC" },
  { value: "linux", label: "Linux computer" },
  { value: "android", label: "Android phone" },
  { value: "ios", label: "iPhone or iPad" }
];

const PLATFORM_TYPES = { darwin: "macos", win32: "windows", linux: "linux" };

export function deviceLabel(value) {
  return DEVICE_OPTIONS.find(item => item.value === value)?.label || "Choose a device";
}

export function isMobileDevice(value) {
  return value === "android" || value === "ios";
}

// Best guess at the device being used. The desktop app reports the real operating system; a browser
// can only offer its User-Agent. The person confirms or changes the guess.
export function detectDeviceType() {
  const desktop = window.campusshieldDesktop;
  if (desktop?.platform && PLATFORM_TYPES[desktop.platform]) return PLATFORM_TYPES[desktop.platform];

  const ua = navigator.userAgent || "";
  if (/Android/i.test(ua)) return "android";
  if (/iPhone|iPad|iPod/i.test(ua)) return "ios";
  if (/Windows/i.test(ua)) return "windows";
  if (/Macintosh|Mac OS X/i.test(ua)) return "macos";
  if (/Linux|X11|CrOS/i.test(ua)) return "linux";
  return "";
}

export function deviceSelectHtml({ id, selected, label = "This device", help = "" }) {
  const options = DEVICE_OPTIONS.map(
    item => `<option value="${item.value}" ${item.value === selected ? "selected" : ""}>${esc(item.label)}</option>`
  ).join("");

  return `
    <label class="field" style="margin-top:12px">
      <span>${esc(label)}</span>
      <select class="input" id="${esc(id)}" name="deviceType" required>
        ${selected ? "" : `<option value="" selected disabled>Choose a device type</option>`}
        ${options}
      </select>
      ${help ? `<span class="helper">${esc(help)}</span>` : ""}
    </label>`;
}

export async function saveDevice({ deviceType, deviceName }) {
  const body = {};
  if (deviceType) body.deviceType = deviceType;
  if (deviceName !== undefined) body.deviceName = deviceName;
  return api("/api/me/device", { method: "PATCH", body });
}
