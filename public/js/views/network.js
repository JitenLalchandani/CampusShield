import { api } from "../api.js";
import { dateTime, esc, icon, num, relativeTime, toast } from "../ui.js";

export const meta = {
  eyebrow: "Network",
  title: "Network & firewall monitor",
  subtitle: "Reads this computer's own network state. It never connects out or changes a setting."
};

const SEVERITY = { high: "bad", medium: "warn", low: "idle" };
const RESOLVER = { local: "Your network", "known-public": "Public resolver", other: "Other" };

function fact(label, value, note = "") {
  return `<div class="net-fact"><span class="helper">${esc(label)}</span><strong>${value}</strong>${note ? `<span class="helper">${esc(note)}</span>` : ""}</div>`;
}

function firewallFact(firewall) {
  if (!firewall) return fact("Firewall", "Not scanned yet");
  if (!firewall.known) return fact("Firewall", "Not checked", firewall.detail);
  return fact("Firewall", firewall.on ? "On" : "Off", firewall.detail);
}

function dnsFact(dns) {
  if (!dns) return fact("DNS servers", "Not scanned yet");
  if (!dns.known) return fact("DNS servers", "Not checked", dns.error || "");
  return fact("DNS servers", dns.servers.map(server => `<span class="mono">${esc(server.address)}</span> <span class="helper">${esc(RESOLVER[server.kind] || "")}</span>`).join("<br>"));
}

function alertRow(alert) {
  const open = alert.status === "open";

  return `<li class="web-event">
    <span class="chip" data-tone="${SEVERITY[alert.severity] || "idle"}">${esc(alert.severity)}</span>
    <span class="shield-alert-main"><strong>${esc(alert.title)}</strong>
      <span class="helper">${esc(alert.detail)}</span>
      <span class="helper">${esc(alert.why || "")}</span>
      <span class="helper" title="${esc(dateTime(alert.lastSeen))}">${open && !alert.active ? "No longer seen at the last scan · " : ""}Last seen ${esc(relativeTime(alert.lastSeen))}${alert.count > 1 ? ` · seen in ${num(alert.count)} scans` : ""}</span></span>
    ${open ? `<button class="btn ghost small" type="button" data-network-dismiss="${esc(alert.id)}">Dismiss</button>` : `<span class="helper">Dismissed</span>`}
  </li>`;
}

function view(status) {
  const scan = status.lastScan;
  const s = status.settings;
  const b = status.bounds;
  const exposure = scan?.exposure;
  const connections = scan?.connections;

  const listeners = !scan
    ? fact("Listening services", "Not scanned yet")
    : exposure?.supported
      ? fact("Listening services", `${num(exposure.networkBound)} reachable, ${num(exposure.riskyCount)} sensitive`, `${num(exposure.total)} in total, ${num(exposure.loopbackOnly)} on this computer only`)
      : fact("Listening services", "Not checked", exposure?.error || "");

  const outbound = !scan
    ? fact("Internet connections", "Not scanned yet")
    : connections?.supported
      ? fact("Internet connections", `${num(connections.internet)} open`, `${num(connections.total)} connections in total`)
      : fact("Internet connections", "Not checked", connections?.error || "");

  const open = status.alerts.filter(alert => alert.status === "open");
  const closed = status.alerts.filter(alert => alert.status !== "open").slice(0, 5);

  return `
    <section class="card protect-section shield-card" id="networkCard">
      <div class="card-head">
        <div><h2>This computer</h2><p>${scan ? `Last scan ${esc(relativeTime(scan.at))}` : "No scan since the server started"}</p></div>
        <span class="chip" data-tone="${status.enabled ? "ok" : "idle"}">${status.enabled ? "On" : "Off"}</span>
      </div>

      <div class="net-facts">
        ${firewallFact(scan?.firewall)}
        ${dnsFact(scan?.dns)}
        ${listeners}
        ${outbound}
      </div>

      <div class="drawer-actions">
        <button class="btn primary" type="button" id="networkScan" ${status.scanning ? "disabled" : ""}>${icon("scan")} Scan now</button>
      </div>
      <p class="helper" id="networkScanNote" aria-live="polite">${scan && !scan.persisted ? "The monitor is off, so this result was shown but nothing was saved." : "A scan reads the socket table, firewall and DNS settings. It sends nothing out."}</p>

      ${
        status.notChecked.length
          ? `<details class="shield-details"><summary>What was not checked</summary><ul class="checklist">${status.notChecked.map(line => `<li>${icon("info")}<span>${esc(line)}</span></li>`).join("")}</ul></details>`
          : ""
      }
    </section>

    <section class="card protect-section shield-card" id="networkAlerts">
      <div class="card-head"><div><h2>Alerts</h2><p>${num(status.openAlerts)} still being seen</p></div></div>
      ${
        open.length
          ? `<ul class="shield-alerts">${open.map(alertRow).join("")}</ul>`
          : `<p class="helper shield-none">${status.enabled ? "No open alerts. Run a scan to check again." : "Turn the monitor on to keep alerts. A scan with it off saves nothing."}</p>`
      }
      ${closed.length ? `<h3 class="shield-sub">Dismissed</h3><ul class="shield-alerts">${closed.map(alertRow).join("")}</ul>` : ""}
    </section>

    <section class="card protect-section shield-card" id="networkSettings">
      <div class="card-head"><div><h2>Settings</h2><p>Changing these needs the account owner or the admin token</p></div></div>

      <label class="switch-row">
        <span><strong>Keep network alerts</strong><span class="helper">Off by default. When on, scans open alerts and count toward your score.</span></span>
        <span class="switch"><input type="checkbox" id="networkEnabled" ${s.enabled ? "checked" : ""} aria-label="Turn on the network monitor"></span>
      </label>
      <label class="switch-row">
        <span><strong>Look at internet connections</strong><span class="helper">Flags clear-text and remote-access connections and one program talking to many addresses.</span></span>
        <span class="switch"><input type="checkbox" id="networkOutbound" ${s.outbound ? "checked" : ""} aria-label="Inspect outbound connections"></span>
      </label>

      <label class="field"><span>Many-connections limit</span>
        <input class="input" id="networkBurst" type="number" min="${b.burstThreshold.min}" max="${b.burstThreshold.max}" step="1" value="${num(s.burstThreshold)}"></label>
      <label class="field"><span>Scan automatically every (minutes, 0 for manual only)</span>
        <input class="input" id="networkInterval" type="number" min="0" max="${b.intervalMinutes.max}" step="1" value="${num(s.intervalMinutes)}"></label>
      <label class="field"><span>Programs to ignore (one per line, up to ${num(b.maxIgnored)})</span>
        <textarea class="input web-list" id="networkIgnored" rows="3" spellcheck="false">${esc(s.ignoredProcesses.join("\n"))}</textarea></label>
      <div class="drawer-actions"><button class="btn primary" type="button" id="networkSave">Save settings</button></div>

      <details class="shield-details"><summary>Rules and limits</summary>
        <ul class="checklist">${status.limits.map(line => `<li>${icon("info")}<span>${esc(line)}</span></li>`).join("")}</ul></details>
    </section>`;
}

export async function render(root) {
  root.innerHTML = `<div class="loading-state"><span class="spinner" aria-hidden="true"></span><p>Reading the network monitor…</p></div>`;

  let status;

  try {
    status = await api("/api/network");
  } catch (error) {
    root.innerHTML = `<section class="card shield-card"><div class="scan-warning">${icon("alert")} <span>${esc(error.message)}</span></div></section>`;
    return;
  }

  root.innerHTML = view(status);
  bind(root);
}

function bind(root) {
  const refresh = () => render(root);

  const patch = async (body, message) => {
    try {
      await api("/api/network/settings", { method: "PATCH", body });
      if (message) toast(message, { type: "success" });
    } catch (error) {
      toast(error.message, { type: "error" });
    }

    refresh();
  };

  root.querySelector("#networkScan")?.addEventListener("click", async event => {
    const button = event.currentTarget;
    const note = root.querySelector("#networkScanNote");
    button.disabled = true;
    note.textContent = "Scanning…";

    try {
      const result = await api("/api/network/scan", { method: "POST", body: {} });
      toast(result.findings.length ? `${num(result.findings.length)} thing${result.findings.length === 1 ? "" : "s"} to look at.` : "Nothing to flag.", { type: result.findings.length ? "info" : "success" });
    } catch (error) {
      toast(error.message, { type: "error" });
    }

    refresh();
  });

  root.querySelector("#networkEnabled")?.addEventListener("change", event => {
    event.currentTarget.disabled = true;
    patch({ enabled: event.currentTarget.checked }, event.currentTarget.checked ? "Network monitor is on." : "Network monitor is off.");
  });

  root.querySelector("#networkOutbound")?.addEventListener("change", event => {
    event.currentTarget.disabled = true;
    patch({ outbound: event.currentTarget.checked }, "Saved.");
  });

  root.querySelector("#networkSave")?.addEventListener("click", () => {
    patch(
      {
        burstThreshold: Number(root.querySelector("#networkBurst").value),
        intervalMinutes: Number(root.querySelector("#networkInterval").value),
        ignoredProcesses: root.querySelector("#networkIgnored").value.split(/\r?\n/).map(line => line.trim()).filter(Boolean)
      },
      "Saved."
    );
  });

  root.querySelectorAll("[data-network-dismiss]").forEach(button => {
    button.addEventListener("click", async () => {
      button.disabled = true;

      try {
        await api(`/api/network/alerts/${encodeURIComponent(button.dataset.networkDismiss)}/dismiss`, { method: "POST", body: {} });
      } catch (error) {
        toast(error.message, { type: "error" });
      }

      refresh();
    });
  });
}
