import { api } from "./api.js";

const VERDICTS = {
  block: { tone: "risk", label: "Blocked" },
  warn: { tone: "warn", label: "Treat with care" },
  allowed: { tone: "ok", label: "On your allow list" },
  "no-signs": { tone: "ok", label: "No obvious signals" }
};

// The server does the checking (POST /api/web/check). Nothing is opened and no reputation service is used.
export async function inspectUrl(raw) {
  const input = String(raw || "").trim();

  if (!input) throw new Error("Paste a link to inspect.");

  const data = await api("/api/web/check", { method: "POST", body: { url: input } });

  return {
    host: data.host || "(runs code)",
    verdict: VERDICTS[data.verdict] || VERDICTS["no-signs"],
    findings: (data.signals || []).map(signal => ({
      tone: signal.points >= 40 ? "risk" : "warn",
      title: String(signal.id).replace(/-/g, " "),
      detail: signal.detail
    })),
    note: "Pattern checks only. CampusShield did not open the link and does not query a live reputation service."
  };
}

export function canHashPasswords() {
  return Boolean(globalThis.crypto?.subtle);
}

// k-anonymity: only the first five characters of the SHA-1 hash leave the
// browser, so the password and its full hash are never sent to the API.
export async function checkBreachedPassword(password) {
  const value = String(password || "");

  if (!value) throw new Error("Enter the password you want to check.");

  if (!canHashPasswords()) {
    throw new Error(
      "Password checks need HTTPS or localhost because browsers hide the hashing API on plain HTTP."
    );
  }

  const digest = await crypto.subtle.digest("SHA-1", new TextEncoder().encode(value));
  const hash = [...new Uint8Array(digest)]
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("")
    .toUpperCase();
  const prefix = hash.slice(0, 5);
  const suffix = hash.slice(5);

  let response;

  try {
    response = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
      headers: { "Add-Padding": "true" }
    });
  } catch {
    throw new Error("Could not reach the Pwned Passwords service. Check the connection and try again.");
  }

  if (!response.ok) {
    throw new Error(`Pwned Passwords returned status ${response.status}. Try again later.`);
  }

  const body = await response.text();

  for (const line of body.split("\n")) {
    const [candidate, count] = line.trim().split(":");

    if (candidate === suffix) {
      const times = Number(count) || 0;

      // Padded rows always report 0 and must be ignored.
      if (times === 0) break;

      return { breached: true, times, prefix };
    }
  }

  return { breached: false, times: 0, prefix };
}
