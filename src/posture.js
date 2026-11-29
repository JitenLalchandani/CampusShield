"use strict";

const OWN_CHECKS = new Set(["ransomware-shield", "usb-autoscan", "web-protection", "network-monitor"]);

// Replaces the three protection checks with each service's current one and rescores.
function mergeProtectionChecks(checks, { shield, usb, web, network }, scoreFindings) {
  const next = [
    ...checks.filter(check => !OWN_CHECKS.has(check.id)),
    shield.postureCheck(),
    usb.postureCheck(),
    web.postureCheck(),
    ...(network ? [network.postureCheck()] : [])
  ];
  const posture = scoreFindings(next);

  return {
    checks: next,
    postureScore: posture.score,
    summary: { passed: posture.passed, attention: posture.attention, unverified: posture.unverified }
  };
}

module.exports = { mergeProtectionChecks };
