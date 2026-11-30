"use strict";

// Dependency-free response compression (Brotli or gzip) using node:zlib.
// Only text-like responses are compressed. Server-sent events, ranges, small bodies and responses
// that already carry a Content-Encoding are left alone.

const zlib = require("node:zlib");

const COMPRESSIBLE =
  /^(?:text\/(?!event-stream)|application\/(?:json|javascript|x-javascript|xml|manifest\+json)|image\/svg\+xml)|\+(?:json|xml)\b/i;

function pickEncoding(header) {
  if (!header) return null;

  const weights = new Map();

  for (const part of String(header).split(",")) {
    const [name, ...params] = part.trim().toLowerCase().split(";");
    const q = params.map(item => item.trim()).find(item => item.startsWith("q="));
    weights.set(name.trim(), q ? Number(q.slice(2)) : 1);
  }

  const accepts = name => (weights.get(name) ?? weights.get("*") ?? 0) > 0;

  if (accepts("br")) return "br";
  if (accepts("gzip")) return "gzip";
  return null;
}

function createCompression({ minBytes = 1024, brotliQuality = 4, gzipLevel = 6 } = {}) {
  return function compression(req, res, next) {
    const encoding = req.method === "HEAD" ? null : pickEncoding(req.headers["accept-encoding"]);

    if (!encoding) return next();

    const write = res.write;
    const end = res.end;
    let decided = false;
    let stream = null;

    function decide() {
      decided = true;

      if (res.headersSent) return;

      const type = String(res.getHeader("Content-Type") || "");
      if (!COMPRESSIBLE.test(type)) return;

      // The same URL can now be served two ways, so caches must key on Accept-Encoding.
      if (typeof res.vary === "function") res.vary("Accept-Encoding");
      else res.setHeader("Vary", "Accept-Encoding");

      const length = Number(res.getHeader("Content-Length"));
      const skip =
        [204, 206, 304].includes(res.statusCode) ||
        res.getHeader("Content-Encoding") ||
        res.getHeader("Content-Range") ||
        /no-transform/i.test(String(res.getHeader("Cache-Control") || "")) ||
        (Number.isFinite(length) && length < minBytes);

      if (skip) return;

      res.setHeader("Content-Encoding", encoding);
      res.removeHeader("Content-Length");

      const etag = res.getHeader("ETag");
      if (typeof etag === "string" && !etag.startsWith("W/")) res.setHeader("ETag", `W/${etag}`);

      stream =
        encoding === "br"
          ? zlib.createBrotliCompress({ params: { [zlib.constants.BROTLI_PARAM_QUALITY]: brotliQuality } })
          : zlib.createGzip({ level: gzipLevel });

      stream.on("data", chunk => {
        if (write.call(res, chunk) === false) stream.pause();
      });
      stream.on("end", () => end.call(res));
      stream.on("error", () => res.destroy());
      res.on("drain", () => stream?.resume());
      res.on("close", () => stream?.destroy());
    }

    res.write = function patchedWrite(chunk, encodingArg, callback) {
      if (!decided) decide();
      if (!stream) return write.apply(res, arguments);

      if (typeof encodingArg === "function") {
        callback = encodingArg;
        encodingArg = undefined;
      }

      return stream.write(chunk, encodingArg, callback);
    };

    res.end = function patchedEnd(chunk, encodingArg, callback) {
      if (!decided) {
        // A single body with no declared length: use its size for the threshold.
        if (chunk && typeof chunk !== "function" && !res.headersSent && res.getHeader("Content-Length") === undefined) {
          res.setHeader("Content-Length", Buffer.byteLength(chunk, typeof encodingArg === "string" ? encodingArg : undefined));
        }

        decide();
      }

      if (!stream) return end.apply(res, arguments);

      if (typeof chunk === "function") {
        callback = chunk;
        chunk = null;
      } else if (typeof encodingArg === "function") {
        callback = encodingArg;
        encodingArg = undefined;
      }

      if (chunk) stream.write(chunk, encodingArg);
      if (callback) res.once("finish", callback);
      stream.end();
      return res;
    };

    return next();
  };
}

module.exports = { createCompression, pickEncoding };
