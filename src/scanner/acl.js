"use strict";

// Windows has no execute bit, so a quarantined file is locked with an access-control entry instead:
// the current user is denied execute and modify on that one file. Restoring removes only that entry,
// so the file's original permissions come back exactly. Other platforms use chmod and need nothing.
//
// Every call returns a result and never throws, so the caller can write it to the audit log.

const { execFile } = require("node:child_process");
const os = require("node:os");

const USER_PATTERN = /^[\w .\-$]{1,64}(\\[\w .\-$]{1,64})?$/;

function runIcacls(args) {
  return new Promise(resolve => {
    execFile("icacls", args, { windowsHide: true, timeout: 15000 }, (error, stdout, stderr) => {
      resolve({ ok: !error, stdout: String(stdout || ""), stderr: String(stderr || error?.message || "") });
    });
  });
}

function currentUser(env = process.env, info = () => os.userInfo()) {
  const name = env.USERNAME || info().username;
  const domain = env.USERDOMAIN;
  return domain && name ? `${domain}\\${name}` : name;
}

function createAcl({ platform = process.platform, run = runIcacls, user = currentUser() } = {}) {
  const supported = platform === "win32";

  function skipped(action) {
    return { ok: true, supported: false, action, platform, message: "Not needed on this platform; permissions use chmod." };
  }

  function badUser(action) {
    return { ok: false, supported: true, action, platform, message: "The current Windows user name could not be used safely." };
  }

  async function harden(file) {
    if (!supported) return skipped("harden");
    if (!USER_PATTERN.test(String(user || ""))) return badUser("harden");

    const result = await run([file, "/deny", `${user}:(X,M)`]);

    return {
      ok: result.ok,
      supported: true,
      action: "harden",
      platform,
      message: result.ok ? `Denied execute and modify for ${user}.` : `icacls could not lock the file: ${result.stderr.trim().split("\n")[0]}`
    };
  }

  async function unharden(file) {
    if (!supported) return skipped("unharden");
    if (!USER_PATTERN.test(String(user || ""))) return badUser("unharden");

    const result = await run([file, "/remove:d", user]);

    return {
      ok: result.ok,
      supported: true,
      action: "unharden",
      platform,
      message: result.ok ? `Removed the deny entry for ${user}.` : `icacls could not unlock the file: ${result.stderr.trim().split("\n")[0]}`
    };
  }

  return { supported, harden, unharden };
}

module.exports = { createAcl, currentUser, USER_PATTERN };
