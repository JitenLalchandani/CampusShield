"use strict";

// Small in-memory fixed-window limiter for baseline API traffic. Keyed by caller address.
function createBaselineLimiter({ max = 120, windowMs = 60_000, methods = ["GET", "PATCH"], now = Date.now } = {}) {
  const hits = new Map();

  return function baselineLimiter(req, res, next) {
    if (!methods.includes(req.method)) return next();

    const time = now();
    const key = req.socket?.remoteAddress || "unknown";
    let entry = hits.get(key);

    if (!entry || time - entry.start >= windowMs) {
      if (hits.size > 1000) {
        for (const [k, v] of hits) if (time - v.start >= windowMs) hits.delete(k);
      }
      entry = { start: time, count: 0 };
      hits.set(key, entry);
    }

    if (++entry.count > max) {
      res.setHeader("Retry-After", String(Math.ceil((entry.start + windowMs - time) / 1000)));
      return res.status(429).json({ error: "Too many requests. Try again in a minute." });
    }

    return next();
  };
}

module.exports = { createBaselineLimiter };
