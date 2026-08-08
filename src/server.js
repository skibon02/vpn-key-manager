"use strict";

const http = require("http");
const fs = require("fs");
const path = require("path");
const lib = require("./lib.js");

const PORT = process.env.PORT || 3456;
const PUBLIC_DIR = path.join(__dirname, "..", "public");

// ─── MIME types ──────────────────────────────────────────────────────

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json",
  ".svg": "image/svg+xml",
  ".png": "image/png",
};

// ─── Simple router ───────────────────────────────────────────────────

function serveStatic(res, urlPath) {
  let filePath = path.join(PUBLIC_DIR, urlPath === "/" ? "index.html" : urlPath);

  // Security: prevent directory traversal
  if (!filePath.startsWith(PUBLIC_DIR)) {
    res.writeHead(403);
    res.end("Forbidden");
    return;
  }

  if (!fs.existsSync(filePath)) {
    res.writeHead(404);
    res.end("Not found");
    return;
  }

  const ext = path.extname(filePath);
  const mime = MIME[ext] || "application/octet-stream";
  const content = fs.readFileSync(filePath);

  res.writeHead(200, { "Content-Type": mime });
  res.end(content);
}

function jsonResponse(res, data, status = 200) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(data));
}

function readBody(req) {
  return new Promise((resolve) => {
    let body = "";
    req.on("data", (chunk) => (body += chunk));
    req.on("end", () => resolve(body));
  });
}

// ─── API handlers ────────────────────────────────────────────────────

async function handleDecode(req, res) {
  const body = await readBody(req);
  try {
    const { key } = JSON.parse(body);
    if (!key || typeof key !== "string") {
      return jsonResponse(res, { error: "Missing 'key' field" }, 400);
    }
    const result = lib.decodeVpnKey(key);
    const configType = lib.detectConfigType(result.json);
    jsonResponse(res, {
      ok: true,
      type: result.type,
      configType,
      configTypeName: lib.ConfigTypeNames[configType] || "Unknown",
      json: result.json,
      reEncoded: lib.encodeVpnKey(result.json),
    });
  } catch (e) {
    jsonResponse(res, { error: e.message }, 400);
  }
}

async function handleEncode(req, res) {
  const body = await readBody(req);
  try {
    const { json } = JSON.parse(body);
    if (!json || typeof json !== "object") {
      return jsonResponse(res, { error: "Missing 'json' object" }, 400);
    }
    const key = lib.encodeVpnKey(json);
    jsonResponse(res, { ok: true, key });
  } catch (e) {
    jsonResponse(res, { error: e.message }, 400);
  }
}

function handleLocalServers(req, res) {
  try {
    const servers = lib.readLocalConfig();
    jsonResponse(res, { ok: true, servers, configPath: lib.CONFIG_PATH });
  } catch (e) {
    jsonResponse(res, { error: e.message }, 500);
  }
}

// ─── Server ──────────────────────────────────────────────────────────

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://localhost:${PORT}`);

  // API routes
  if (url.pathname === "/api/decode" && req.method === "POST") {
    return handleDecode(req, res);
  }
  if (url.pathname === "/api/encode" && req.method === "POST") {
    return handleEncode(req, res);
  }
  if (url.pathname === "/api/local-servers" && req.method === "GET") {
    return handleLocalServers(req, res);
  }

  // Static files
  serveStatic(res, url.pathname);
});

server.listen(PORT, () => {
  console.log(`VPN Key Manager running at http://localhost:${PORT}`);
});