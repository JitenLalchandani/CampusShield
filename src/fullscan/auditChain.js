"use strict";

// Append-only record of every change a person approved. Each line carries the hash of the line before
// it, so editing or removing an earlier line is detectable. The file is only ever opened for append.

const crypto = require("node:crypto");
const fs = require("node:fs/promises");
const path = require("node:path");

const GENESIS = "0".repeat(64);

function digest(previous, body) {
  return crypto.createHash("sha256").update(`${previous}\n${body}`).digest("hex");
}

function createAuditChain(dataDir, fileName = "remediation-audit.jsonl") {
  const file = path.join(dataDir, fileName);
  let tail = null;
  let queue = Promise.resolve();

  async function readLines() {
    try {
      const text = await fs.readFile(file, "utf8");
      return text.split("\n").filter(Boolean);
    } catch (error) {
      if (error.code === "ENOENT") return [];
      throw error;
    }
  }

  async function lastHash() {
    if (tail) return tail;
    const lines = await readLines();
    const last = lines.length ? JSON.parse(lines[lines.length - 1]) : null;
    tail = last ? last.hash : GENESIS;
    return tail;
  }

  function append(entry) {
    const run = queue.then(async () => {
      await fs.mkdir(dataDir, { recursive: true });
      const previous = await lastHash();
      const body = JSON.stringify({ time: new Date().toISOString(), ...entry });
      const hash = digest(previous, body);

      await fs.appendFile(file, `${JSON.stringify({ body, previous, hash })}\n`, { mode: 0o600 });
      tail = hash;
      return { ...JSON.parse(body), hash };
    });

    queue = run.catch(() => {});
    return run;
  }

  async function list(limit = 100) {
    const lines = await readLines();
    return lines
      .slice(-limit)
      .map(line => {
        const parsed = JSON.parse(line);
        return { ...JSON.parse(parsed.body), hash: parsed.hash };
      })
      .reverse();
  }

  // Walks the whole file. Returns where the chain first breaks, or null when it is intact.
  async function verify() {
    const lines = await readLines();
    let previous = GENESIS;

    for (let index = 0; index < lines.length; index += 1) {
      let parsed;

      try {
        parsed = JSON.parse(lines[index]);
      } catch {
        return { intact: false, entries: lines.length, brokenAt: index + 1 };
      }

      if (parsed.previous !== previous || parsed.hash !== digest(previous, parsed.body)) {
        return { intact: false, entries: lines.length, brokenAt: index + 1 };
      }

      previous = parsed.hash;
    }

    return { intact: true, entries: lines.length, brokenAt: null };
  }

  return { file, append, list, verify };
}

module.exports = { createAuditChain, GENESIS };
