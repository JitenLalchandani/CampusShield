"use strict";

// Cache-Control for files served from public/. The app's scripts and styles are not fingerprinted,
// so they stay short-lived and revalidate with their ETag: a deploy shows up within minutes. Icons
// and fonts rarely change and cache for a week. Pages, the service worker and the manifest always
// revalidate, because they decide which other files the browser asks for.

const path = require("node:path");

const NO_CACHE = new Set([".html", ".webmanifest"]);
const LONG = new Set([".png", ".jpg", ".jpeg", ".webp", ".gif", ".ico", ".svg", ".woff", ".woff2"]);
const SHORT = new Set([".js", ".mjs", ".css", ".map"]);

const WEEK = 7 * 24 * 60 * 60;
const FIVE_MINUTES = 5 * 60;

function cacheControlFor(filePath) {
  const name = path.basename(filePath).toLowerCase();
  const ext = path.extname(name);

  if (name === "sw.js" || NO_CACHE.has(ext)) return "no-cache";
  if (LONG.has(ext)) return `public, max-age=${WEEK}`;
  if (SHORT.has(ext)) return `public, max-age=${FIVE_MINUTES}, must-revalidate`;
  return "public, max-age=3600";
}

function setStaticHeaders(res, filePath) {
  res.setHeader("Cache-Control", cacheControlFor(filePath));
}

module.exports = { cacheControlFor, setStaticHeaders };
