import { api, streamEvents } from "../api.js";
import { deviceLabel, isMobileDevice } from "../device.js";
import { dateTime, esc, num, relativeTime, toast } from "../ui.js";

export const meta = {
  eyebrow: "Device scan",
  title: "Scan and clean this device",
  subtitle: "Reads files, running programs, network connections and security settings. Nothing is changed until you approve it."
};

const TONE = { critical: "bad", high: "bad", medium: "warn", low: "idle", info: "idle" };
const VERDICT = {
  safe: { tone: "ok", title: "Device Safe", note: "No threats or risks were found in what was checked." },
  at_risk: { tone: "warn", title: "Threats / Risks Detected", note: "Review the items below and clean what you do not trust." },
  critical: { tone: "bad", title: "Threats / Risks Detected", note: "Serious items were found. Review and clean them now." },
  unverified: { tone: "idle", title: "Not checked from here", note: "CampusShield cannot read this kind of device. Follow the guided checks on the device itself." }
};
const ACTION_LABEL = { quarantine: "Quarantine", delete: "Delete permanently", kill_process: "Stop program", dismiss: "Dismiss" };

const state = { tab: "scan", selected: new Set(), result: null, timer: null, stream: null, status: null, quarantine: [], audit: null, root: null };

function stopPolling() {
  if (state.timer) clearInterval(state.timer);
  state.timer = null;
  if (state.stream) state.stream.abort();
  state.stream = null;
}

function target(finding) {
  if (finding.targetPath) return finding.targetPath;
  if (finding.pid) return `Program ${finding.name || ""} (pid ${finding.pid}) at ${finding.exe}`;
  return finding.title || "";
}

function cleanable(finding) {
  return !finding.dismissed && !finding.resolved && finding.allowedActions.some(action => ["quarantine", "delete", "kill_process"].includes(action));
}

function findingRow(finding) {
  const open = !finding.dismissed && !finding.resolved;
  const canSelect = open && cleanable(finding);
  const state_ = finding.resolved ? `Handled: ${ACTION_LABEL[finding.resolved] || finding.resolved}` : finding.dismissed ? "Dismissed" : "";

  return `<li class="web-event ds-finding">
    ${canSelect ? `<input type="checkbox" data-ds-select="${esc(finding.id)}" aria-label="Select ${esc(finding.title || "finding")}" ${state.selected.has(finding.id) ? "checked" : ""}>` : `<span class="ds-spacer"></span>`}
    <span class="chip" data-tone="${TONE[finding.severity] || "idle"}">${esc(finding.severity)}</span>
    <span class="shield-alert-main">
      <strong>${esc(finding.title || finding.category)}</strong>
      <span class="helper">${esc(finding.reason || "")}</span>
      <span class="helper">Evidence: ${esc(finding.evidence || "none recorded")}</span>
      ${finding.targetPath || finding.pid ? `<span class="helper mono ds-path">${esc(target(finding))}</span>` : ""}
      ${finding.guide ? `<span class="helper">How to fix: ${esc(finding.guide)}</span>` : ""}
      ${finding.steps ? `<details class="ds-steps"><summary>Steps on the device</summary><ol>${finding.steps.map(step => `<li>${esc(step)}</li>`).join("")}</ol></details>` : ""}
      ${finding.runningPids?.length ? `<span class="helper">This file is running now (pid ${finding.runningPids.map(esc).join(", ")}).</span>` : ""}
    </span>
    ${state_ ? `<span class="helper">${esc(state_)}</span>` : open && finding.allowedActions.includes("dismiss") && !finding.steps ? `<button class="btn ghost small" type="button" data-ds-dismiss="${esc(finding.id)}">Dismiss</button>` : ""}
  </li>`;
}

function progressHtml(progress) {
  const running = progress.status === "scanning";
  if (!running) return "";

  return `<div class="card ds-progress" role="status" aria-live="polite">
    <p><strong>${esc(progress.phase === "stopping" ? "Stopping the scan" : progress.phase === "files" ? "Scanning files" : progress.phase === "processes" ? "Checking running programs" : progress.phase === "network" ? "Checking network connections" : progress.phase === "posture" ? "Checking security settings" : "Starting")}</strong></p>
    <p class="helper"><span class="mono">${num(progress.scannedCount)}</span> files scanned · <span class="mono">${num(progress.findingsCount)}</span> findings so far</p>
    <p class="helper mono ds-path" title="${esc(progress.currentPath || "")}">${esc(progress.currentPath || "Waiting for the first folder…")}</p>
    <button class="btn ghost small" type="button" data-ds-cancel>Stop scan</button>
  </div>`;
}

function verdictHtml(result) {
  const verdict = VERDICT[result.overallStatus] || VERDICT.unverified;
  const c = result.coverage;
  const notes = [];

  if (c.permissionSkipped) notes.push(`${num(c.permissionSkipped)} folders or files could not be read (permission denied).${state.status?.hostType === "macos" ? " Grant Full Disk Access to include them." : ""}`);
  if (c.protectedSkipped) notes.push(`${num(c.protectedSkipped)} system folders were skipped on purpose.`);
  if (c.truncated) notes.push(`The scan stopped early (${esc(c.stopReason || "limit reached")}), so not every file was read.`);

  return `<section class="card ds-verdict" data-tone="${verdict.tone}">
    <div>
      <p class="eyebrow">${esc(deviceLabel(result.deviceType))} · ${esc(result.mode)} scan · ${esc(relativeTime(result.finishedAt))}</p>
      <h2>${esc(verdict.title)}</h2>
      <p class="helper">${esc(verdict.note)}</p>
    </div>
    ${typeof result.score === "number" ? `<div class="ds-score"><strong>${num(result.score)}</strong><span class="helper">of 100</span></div>` : ""}
    <ul class="helper ds-coverage">
      <li>${num(c.filesScanned)} files scanned in ${num(c.roots.length)} folders</li>
      ${notes.map(note => `<li>${note}</li>`).join("")}
      ${result.notChecked.map(item => `<li>Not checked: ${esc(item.title)}. ${esc(item.reason)}</li>`).join("")}
    </ul>
  </section>`;
}

function reviewHtml(result) {
  const items = result.findings;
  const mobile = isMobileDevice(result.deviceType);

  if (!items.length) {
    return `<div class="card"><p><strong>Nothing to review.</strong></p><p class="helper">No files, programs, connections or settings were flagged.</p></div>`;
  }

  const cleanableCount = items.filter(cleanable).length;

  return `<section class="card">
    <div class="ds-review-head">
      <h2>${mobile ? "Guided checks" : "Review & Clean"}</h2>
      ${mobile ? "" : `<div class="ds-review-actions">
        <button class="btn ghost small" type="button" data-ds-all ${cleanableCount ? "" : "disabled"}>Select all</button>
        <button class="btn primary" type="button" data-ds-clean ${state.selected.size ? "" : "disabled"}>Clean Selected (${state.selected.size})</button>
      </div>`}
    </div>
    <ul class="web-events">${items.map(findingRow).join("")}</ul>
  </section>`;
}

function scanControls(status) {
  const caps = status.capabilities;
  const running = status.progress.status === "scanning";

  if (!caps) return `<div class="card"><p><strong>Choose a device type.</strong></p><p class="helper">Use the device badge in the header.</p></div>`;

  if (caps.family === "mobile") {
    return `<div class="card">
      <p><strong>${esc(caps.label)}</strong></p>
      <p class="helper">${esc(caps.note)}</p>
      <div class="ds-modes"><button class="btn primary" type="button" data-ds-start="quick" ${running ? "disabled" : ""}>Show guided checks</button></div>
      <p class="helper">To check a link on the phone, use the web checker in this app.</p>
    </div>`;
  }

  if (status.mismatch) {
    return `<div class="card"><p><strong>This computer is a ${esc(deviceLabel(status.hostType))}.</strong></p><p class="helper">You chose ${esc(caps.label)}, which CampusShield cannot scan from here. Switch the device badge to ${esc(deviceLabel(status.hostType))}, or run CampusShield on that computer.</p></div>`;
  }

  return `<div class="card">
    <p><strong>${esc(caps.label)}</strong> · ${esc(caps.note)}</p>
    <p class="helper">Security settings checked: ${esc(caps.postureChecks.join(", "))}.</p>
    <div class="ds-modes">
      <button class="btn primary" type="button" data-ds-start="full" ${running ? "disabled" : ""}>Full Device Scan</button>
      <button class="btn ghost" type="button" data-ds-start="quick" ${running ? "disabled" : ""}>Quick Scan</button>
    </div>
    <p class="helper">Quick: Downloads, Desktop, temporary and startup folders. Full: your home folder, installed applications, external drives and startup folders. System folders are skipped.</p>
  </div>`;
}

function quarantineHtml() {
  const rows = state.quarantine.map(entry => `<li class="web-event ds-finding ds-q">
      <input type="checkbox" data-ds-qselect="${esc(entry.id)}" aria-label="Select ${esc(entry.originalPath || entry.id)}" ${state.selected.has(`q:${entry.id}`) ? "checked" : ""}>
      <span class="shield-alert-main">
        <strong class="mono ds-path">${esc(entry.originalPath || "Unknown path")}</strong>
        <span class="helper">Quarantined ${esc(relativeTime(entry.quarantinedAt || entry.createdAt))} · SHA-256 <span class="mono">${esc(String(entry.sha256 || "").slice(0, 16))}…</span></span>
      </span>
    </li>`).join("");

  const picked = [...state.selected].filter(id => id.startsWith("q:")).length;

  return `<section class="card">
    <div class="ds-review-head">
      <h2>Quarantine Manager</h2>
      <div class="ds-review-actions">
        <button class="btn ghost small" type="button" data-ds-qaction="restore" ${picked ? "" : "disabled"}>Restore (not a threat)</button>
        <button class="btn ghost small" type="button" data-ds-qaction="permanent_delete" ${picked ? "" : "disabled"}>Delete permanently</button>
      </div>
    </div>
    <p class="helper">Quarantined files cannot run. Restore a false positive, or delete a threat for good.</p>
    ${rows ? `<ul class="web-events">${rows}</ul>` : `<p class="helper">Nothing is quarantined.</p>`}
  </section>`;
}

function logHtml() {
  const audit = state.audit;
  if (!audit) return `<div class="card"><p class="helper">Loading…</p></div>`;

  return `<section class="card">
    <h2>Clean-up log</h2>
    <p class="helper">${audit.chain.intact ? `${num(audit.chain.entries)} entries. The record is intact: each entry is chained to the one before it.` : `The record was altered at entry ${num(audit.chain.brokenAt)}.`}</p>
    ${audit.entries.length ? `<ul class="web-events">${audit.entries.map(entry => `<li class="web-event">
      <span class="chip" data-tone="${entry.ok ? "ok" : "warn"}">${entry.ok ? "done" : "failed"}</span>
      <span class="shield-alert-main"><strong>${esc(ACTION_LABEL[entry.action] || entry.action)}</strong>
        <span class="helper mono ds-path">${esc(entry.target || "")}</span>
        <span class="helper" title="${esc(dateTime(entry.time))}">${esc(relativeTime(entry.time))} · ${esc(entry.by || "")}${entry.code ? ` · ${esc(entry.code)}` : ""}</span></span>
    </li>`).join("")}</ul>` : `<p class="helper">No changes have been made.</p>`}
  </section>`;
}

function consentModal(selected) {
  const files = selected.filter(item => item.category === "file");
  const programs = selected.filter(item => item.category === "process");
  const running = files.filter(item => item.runningPids?.length);

  const list = items => items.map(item => `<li class="mono ds-path">${esc(target(item))}</li>`).join("");

  const overlay = document.createElement("div");
  overlay.className = "ds-modal";
  overlay.innerHTML = `<div class="ds-dialog card" role="dialog" aria-modal="true" aria-labelledby="dsConsentTitle">
    <h2 id="dsConsentTitle">Confirm clean-up</h2>
    <p class="helper">These exact items will be changed. Nothing else is touched.</p>

    ${files.length ? `<div class="ds-group">
      <label class="field"><span>${num(files.length)} file${files.length === 1 ? "" : "s"}</span>
        <select class="input" id="dsFileAction">
          <option value="quarantine">Quarantine (move to a locked folder, can be restored)</option>
          <option value="delete">Delete permanently (cannot be undone)</option>
        </select></label>
      <ul>${list(files)}</ul>
    </div>` : ""}

    ${programs.length ? `<div class="ds-group">
      <p><strong>Stop ${num(programs.length)} running program${programs.length === 1 ? "" : "s"}</strong></p>
      <ul>${list(programs)}</ul>
    </div>` : ""}

    ${running.length ? `<label class="ds-check"><input type="checkbox" id="dsTerminate"> Stop the running program${running.length === 1 ? "" : "s"} first, so the file can be moved. Unsaved work in ${running.length === 1 ? "it" : "them"} will be lost.</label>` : ""}

    <label class="ds-check"><input type="checkbox" id="dsConfirm"> I understand and approve these changes.</label>

    <div class="ds-dialog-actions">
      <button class="btn ghost" type="button" id="dsCancel">Cancel</button>
      <button class="btn primary" type="button" id="dsGo" disabled>Confirm and clean</button>
    </div>
  </div>`;

  document.body.appendChild(overlay);
  const go = overlay.querySelector("#dsGo");
  const confirm = overlay.querySelector("#dsConfirm");
  const terminate = overlay.querySelector("#dsTerminate");
  const close = () => overlay.remove();

  const sync = () => {
    go.disabled = !(confirm.checked && (!terminate || terminate.checked || !running.length));
  };

  confirm.addEventListener("change", sync);
  terminate?.addEventListener("change", sync);
  overlay.querySelector("#dsCancel").addEventListener("click", close);
  overlay.addEventListener("click", event => { if (event.target === overlay) close(); });
  overlay.addEventListener("keydown", event => { if (event.key === "Escape") close(); });
  confirm.focus();

  return new Promise(resolve => {
    overlay.querySelector("#dsCancel").addEventListener("click", () => resolve(null));
    overlay.addEventListener("click", event => { if (event.target === overlay) resolve(null); });
    go.addEventListener("click", () => {
      const fileAction = overlay.querySelector("#dsFileAction")?.value || "quarantine";
      const stopRunning = Boolean(terminate?.checked);
      close();
      resolve({ fileAction, stopRunning });
    });
  });
}

async function remediate(body) {
  return api("/api/remediate", { method: "POST", body });
}

async function cleanSelected() {
  const selected = state.result.findings.filter(item => state.selected.has(item.id) && cleanable(item));
  if (!selected.length) return;

  const choice = await consentModal(selected);
  if (!choice) return;

  const files = selected.filter(item => item.category === "file").map(item => item.id);
  const programs = selected.filter(item => item.category === "process").map(item => item.id);
  const outcomes = [];

  try {
    // Files go first so a running file is stopped under the consent given for it.
    if (files.length) outcomes.push(...(await remediate({ confirmed: true, findingIds: files, action: choice.fileAction, terminateRunning: choice.stopRunning })).results);
    if (programs.length) outcomes.push(...(await remediate({ confirmed: true, findingIds: programs, action: "kill_process" })).results);
  } catch (error) {
    toast(error.message, { type: "error", timeout: 6000 });
    return;
  }

  const ok = outcomes.filter(item => item.ok).length;
  const failed = outcomes.filter(item => !item.ok);

  toast(`${ok} of ${outcomes.length} item${outcomes.length === 1 ? "" : "s"} cleaned.${failed.length ? ` ${failed[0].message}` : ""}`, { type: failed.length ? "error" : "success", timeout: 6000 });
  state.selected.clear();
  state.result = await api("/api/fullscan/result");
  await load();
}

async function load() {
  const [status, quarantine, audit] = await Promise.all([
    api("/api/fullscan"),
    api("/api/fullscan/quarantine").catch(() => ({ entries: [] })),
    api("/api/remediate/audit?limit=50").catch(() => null)
  ]);

  state.status = status;
  state.quarantine = quarantine.entries;
  state.audit = audit;

  if (!state.result && status.hasResult) state.result = await api("/api/fullscan/result").catch(() => null);
  paint();

  if (status.progress.status === "scanning") poll();
}

function showProgress(progress) {
  state.status = { ...state.status, progress };
  const box = state.root?.querySelector("#dsProgress");
  if (box) box.innerHTML = progressHtml(progress);
}

// Called when a scan ends (any way): fetch the result and redraw.
async function finish(progress) {
  stopPolling();

  if (progress.status === "failed") toast(progress.error || "The scan failed.", { type: "error", timeout: 6000 });
  else if (progress.status === "cancelled") toast("Scan stopped. Showing what was checked so far.", { timeout: 5000 });

  if (progress.status !== "failed") state.result = await api("/api/fullscan/result").catch(() => null);
  state.selected.clear();
  await load();
}

// Live progress over server-sent events. If the stream cannot open or drops, fall back to asking
// for progress every 700 ms so the page still works behind proxies that buffer streams.
function poll() {
  if (state.timer || state.stream) return;

  const controller = new AbortController();
  state.stream = controller;
  let ended = false;

  streamEvents(
    "/api/fullscan/events",
    (name, progress) => {
      if (!location.hash.startsWith("#/devicescan")) return stopPolling();
      if (name === "done") { ended = true; finish(progress); return; }
      showProgress(progress);
    },
    { signal: controller.signal }
  )
    .then(() => { if (!ended && !controller.signal.aborted) fallbackPoll(); })
    .catch(() => { if (!controller.signal.aborted) fallbackPoll(); });
}

function fallbackPoll() {
  if (state.timer) return;
  state.stream = null;

  state.timer = setInterval(async () => {
    // The shared view container belongs to whichever page is open, so stop when this one is left.
    if (!location.hash.startsWith("#/devicescan")) return stopPolling();

    try {
      const progress = await api("/api/fullscan/progress");
      if (progress.status === "scanning") return showProgress(progress);
      await finish(progress);
    } catch (error) {
      stopPolling();
      toast(error.message, { type: "error" });
    }
  }, 700);
}

function paint() {
  const root = state.root;
  if (!root || !state.status || !location.hash.startsWith("#/devicescan")) return;

  const tabs = [["scan", "Scan"], ["quarantine", `Quarantine (${num(state.quarantine.length)})`], ["log", "Clean-up log"]];
  const mobile = isMobileDevice(state.status.deviceType);

  root.innerHTML = `
    <div class="ds-tabs" role="tablist">
      ${tabs.filter(([key]) => !(mobile && key !== "scan")).map(([key, label]) => `<button class="btn ${state.tab === key ? "primary" : "ghost"} small" type="button" role="tab" aria-selected="${state.tab === key}" data-ds-tab="${key}">${esc(label)}</button>`).join("")}
    </div>
    ${state.tab === "scan" ? `
      ${scanControls(state.status)}
      <div id="dsProgress">${progressHtml(state.status.progress)}</div>
      ${state.result ? verdictHtml(state.result) + reviewHtml(state.result) : ""}
    ` : state.tab === "quarantine" ? quarantineHtml() : logHtml()}
  `;
}

async function start(mode) {
  try {
    state.result = null;
    state.selected.clear();
    const progress = await api("/api/fullscan/start", { method: "POST", body: { mode } });
    state.status = { ...state.status, progress };
    paint();
    poll();
  } catch (error) {
    toast(error.message, { type: "error", timeout: 6000 });
  }
}

async function quarantineAction(action) {
  const ids = [...state.selected].filter(id => id.startsWith("q:")).map(id => id.slice(2));
  const entries = state.quarantine.filter(entry => ids.includes(entry.id));
  if (!entries.length) return;

  const wording = action === "restore" ? "Restore these files to their original folders?" : "Permanently delete these files? This cannot be undone.";
  const confirmed = window.confirm(`${wording}\n\n${entries.map(entry => entry.originalPath).join("\n")}`);
  if (!confirmed) return;

  try {
    const result = await remediate({ confirmed: true, quarantineIds: ids, action });
    const ok = result.results.filter(item => item.ok).length;
    toast(`${ok} of ${result.results.length} item${result.results.length === 1 ? "" : "s"} ${action === "restore" ? "restored" : "deleted"}.`, { type: ok === result.results.length ? "success" : "error" });
  } catch (error) {
    toast(error.message, { type: "error", timeout: 6000 });
  }

  state.selected.clear();
  await load();
}

async function dismiss(id) {
  try {
    await remediate({ confirmed: true, findingIds: [id], action: "dismiss" });
    state.result = await api("/api/fullscan/result");
    paint();
  } catch (error) {
    toast(error.message, { type: "error" });
  }
}

export async function render(root) {
  stopPolling();
  state.root = root;
  root.innerHTML = `<div class="loading-state"><span class="spinner" aria-hidden="true"></span><p>Loading device scan…</p></div>`;

  await load();

  root.onclick = async event => {
    const hit = selector => event.target.closest(selector);
    const tab = hit("[data-ds-tab]");
    const startBtn = hit("[data-ds-start]");

    if (tab) { state.tab = tab.dataset.dsTab; state.selected.clear(); paint(); if (state.tab === "log") load(); return; }
    if (startBtn) return start(startBtn.dataset.dsStart);
    if (hit("[data-ds-cancel]")) {
      const button = hit("[data-ds-cancel]");
      button.disabled = true;
      button.textContent = "Stopping…";
      api("/api/scan/cancel", { method: "POST" }).catch(error => toast(error.message, { type: "error" }));
      return;
    }
    if (hit("[data-ds-clean]")) return cleanSelected();
    if (hit("[data-ds-all]")) { state.result.findings.filter(cleanable).forEach(item => state.selected.add(item.id)); paint(); return; }
    if (hit("[data-ds-dismiss]")) return dismiss(hit("[data-ds-dismiss]").dataset.dsDismiss);
    if (hit("[data-ds-qaction]")) return quarantineAction(hit("[data-ds-qaction]").dataset.dsQaction);
  };

  root.onchange = event => {
    const pick = event.target.closest("[data-ds-select]");
    const qpick = event.target.closest("[data-ds-qselect]");
    const key = pick ? pick.dataset.dsSelect : qpick ? `q:${qpick.dataset.dsQselect}` : null;

    if (!key) return;
    if (event.target.checked) state.selected.add(key); else state.selected.delete(key);
    paint();
  };
}

export function cleanup() {
  stopPolling();
}
