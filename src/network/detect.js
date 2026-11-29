"use strict";

// Turns one read of the socket table, firewall and DNS settings into explainable findings. Pure:
// no commands, no network, no clock. Every finding states the fact it rests on. A finding is a
// reason to look, not proof of an attack.

const CLEARTEXT_PORTS = new Map([
  [21, "FTP"],
  [23, "Telnet"],
  [110, "POP3"],
  [143, "IMAP"]
]);

const REMOTE_ADMIN_PORTS = new Map([
  [445, "SMB file sharing"],
  [2375, "the Docker API"],
  [3389, "Remote Desktop"],
  [5900, "VNC screen sharing"]
]);

const SEVERITY_RANK = { low: 1, medium: 2, high: 3 };

function who(connection) {
  if (connection.process) return `${connection.process}${connection.pid ? ` (PID ${connection.pid})` : ""}`;
  return connection.pid ? `PID ${connection.pid}` : "an unnamed process";
}

function analyze({ exposure, connections, firewall }, settings) {
  const findings = [];
  const ignored = new Set(settings.ignoredProcesses.map(name => name.toLowerCase()));
  const skip = name => Boolean(name) && ignored.has(String(name).toLowerCase());

  // 1. Services reachable from other machines on sensitive ports (only when the socket table was read).
  if (exposure?.supported) {
    const firewallOff = Boolean(firewall?.known) && firewall.on === false;

    for (const service of exposure.services || []) {
      if (!service.risky || skip(service.process)) continue;

      findings.push({
        fingerprint: `exposed:${service.protocol}:${service.port}`,
        kind: "exposed-service",
        severity: firewallOff ? "high" : "medium",
        title: `${service.service || "Service"} reachable on port ${service.port}`,
        detail: `${service.protocol} listener on ${service.address}${service.process ? ` by ${service.process}${service.pid ? ` (PID ${service.pid})` : ""}` : ""}.${firewallOff ? " The firewall is off." : ""}`,
        why: service.riskNote,
        process: service.process || null,
        remote: null,
        port: service.port,
        protocol: service.protocol
      });
    }
  }

  // 2. Outbound connections, only when the person left outbound inspection on.
  if (settings.outbound && connections?.supported) {
    const remotes = new Map();

    for (const connection of connections.connections) {
      if (connection.remoteScope !== "public" || skip(connection.process)) continue;

      const key = connection.process || `pid:${connection.pid ?? "?"}`;
      if (!remotes.has(key)) remotes.set(key, new Set());
      remotes.get(key).add(connection.remoteAddress);

      const clear = CLEARTEXT_PORTS.get(connection.remotePort);
      if (clear) {
        findings.push({
          fingerprint: `cleartext:${key}:${connection.remoteAddress}:${connection.remotePort}`,
          kind: "cleartext-outbound",
          severity: "medium",
          title: `${clear} connection to the internet`,
          detail: `${who(connection)} is connected to ${connection.remoteAddress}:${connection.remotePort}.`,
          why: `${clear} sends what it carries without encryption, so anyone on the path can read it.`,
          process: connection.process,
          remote: connection.remoteAddress,
          port: connection.remotePort,
          protocol: "TCP"
        });
      }

      const admin = REMOTE_ADMIN_PORTS.get(connection.remotePort);
      if (admin) {
        findings.push({
          fingerprint: `remote-admin:${key}:${connection.remoteAddress}:${connection.remotePort}`,
          kind: "remote-admin-outbound",
          severity: "medium",
          title: `Connection to ${admin} on the internet`,
          detail: `${who(connection)} is connected to ${connection.remoteAddress}:${connection.remotePort}.`,
          why: "This is normal if you started it. If you did not, a program on this computer may be reaching out.",
          process: connection.process,
          remote: connection.remoteAddress,
          port: connection.remotePort,
          protocol: "TCP"
        });
      }
    }

    for (const [key, set] of remotes) {
      if (set.size < settings.burstThreshold) continue;

      findings.push({
        fingerprint: `burst:${key}`,
        kind: "connection-burst",
        severity: "medium",
        title: `Many internet connections from ${key.startsWith("pid:") ? `PID ${key.slice(4)}` : key}`,
        detail: `${set.size} different internet addresses are connected at once (your limit is ${settings.burstThreshold}).`,
        why: "Scanners and some malware do this. Browsers, sync tools and download managers do too, so add known programs to the ignore list.",
        process: key.startsWith("pid:") ? null : key,
        remote: null,
        port: null,
        protocol: "TCP"
      });
    }
  }

  const seen = new Set();

  return findings
    .filter(finding => (seen.has(finding.fingerprint) ? false : seen.add(finding.fingerprint)))
    .sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.fingerprint.localeCompare(b.fingerprint));
}

module.exports = { analyze, SEVERITY_RANK, CLEARTEXT_PORTS, REMOTE_ADMIN_PORTS };
