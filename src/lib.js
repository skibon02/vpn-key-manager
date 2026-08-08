"use strict";

const crypto = require("crypto");
const zlib = require("zlib");

// ─── Constants (matching C++ amnezia code) ───────────────────────────

// Signature prepended to premium V1/V2 keys before base64url
const AMNEZIA_CONFIG_SIGNATURE = Buffer.from("000000ff", "hex"); // 4 bytes: 00 00 00 FF

// Config file path on Linux
const CONFIG_PATH = `${process.env.HOME}/.config/AmneziaVPN.ORG/AmneziaVPN.conf`;

// Config type enum (matching serverConfigUtils.h)
const ConfigType = {
  AmneziaFreeV2: 0,
  AmneziaFreeV3: 1,
  AmneziaPremiumV1: 2,
  AmneziaPremiumV2: 3,
  SelfHosted: 4,
  ExternalPremium: 5,
  SelfHostedAdmin: 8,
  SelfHostedUser: 9,
  Native: 10,
  Invalid: 11,
};

const ConfigTypeNames = {
  [ConfigType.AmneziaFreeV2]: "Amnezia Free V2 (legacy)",
  [ConfigType.AmneziaFreeV3]: "Amnezia Free V3",
  [ConfigType.AmneziaPremiumV1]: "Amnezia Premium V1 (legacy)",
  [ConfigType.AmneziaPremiumV2]: "Amnezia Premium V2",
  [ConfigType.SelfHosted]: "Self-Hosted",
  [ConfigType.ExternalPremium]: "External Premium",
  [ConfigType.SelfHostedAdmin]: "Self-Hosted Admin",
  [ConfigType.SelfHostedUser]: "Self-Hosted User",
  [ConfigType.Native]: "Native (third-party config)",
  [ConfigType.Invalid]: "Invalid",
};

// ─── Config type detection (matching serverConfigUtils.cpp) ──────────

function detectConfigType(json) {
  const configVersion = json.config_version;
  const apiConfig = json.api_config || {};

  switch (configVersion) {
    case 1: {
      // Telegram source
      const apiEndpoint = json.api_endpoint || "";
      if (apiEndpoint.includes("api.amnezia.org")) return ConfigType.AmneziaPremiumV1;
      if (apiEndpoint.includes("free.amnezia.org")) return ConfigType.AmneziaFreeV2;
      return ConfigType.AmneziaPremiumV1;
    }
    case 2: {
      // AmneziaGateway source
      const st = apiConfig.service_type || "";
      if (st === "amnezia-premium") return ConfigType.AmneziaPremiumV2;
      if (st === "amnezia-free") return ConfigType.AmneziaFreeV3;
      if (st === "external-premium") return ConfigType.ExternalPremium;
      return ConfigType.Invalid;
    }
    default: {
      // Non-API configs
      if (_hasThirdPartyConfig(json)) return ConfigType.Native;
      // Check for self-hosted admin (has credentials)
      if (json.userName || json.password || json.port) return ConfigType.SelfHostedAdmin;
      if (json.hostName) return ConfigType.SelfHostedUser;
      return ConfigType.Invalid;
    }
  }
}

function _hasThirdPartyConfig(json) {
  const containers = json.containers || [];
  for (const c of containers) {
    for (const [key, val] of Object.entries(c)) {
      if (key === "container") continue;
      if (val && val.isThirdPartyConfig === true) return true;
    }
  }
  return false;
}

// ─── Unicode escaping (matching escapeUnicode in apiUtils.cpp) ───────

function escapeUnicode(str) {
  let out = "";
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code < 0x20 || code > 0x7e) {
      out += "\\u" + code.toString(16).padStart(4, "0");
    } else {
      out += str[i];
    }
  }
  return out;
}

// ─── Base64url (matching QByteArray::Base64UrlEncoding) ──────────────

function base64urlEncode(buf) {
  return buf
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function base64urlDecode(str) {
  str = str.replace(/-/g, "+").replace(/_/g, "/");
  while (str.length % 4 !== 0) str += "=";
  return Buffer.from(str, "base64");
}

// ─── zlib compress/decompress (matching qCompress/qUncompress) ───────
//
// Qt's qCompress produces: [4-byte big-endian uncompressed size] + [deflate data]
// The deflate data may be raw deflate or zlib-wrapped, depending on Qt version.
// Qt's qUncompress reads the 4-byte header, then calls inflate on the rest.
//
// The "premium" encoding strips the 4-byte size header (see apiUtils.cpp line 210:
//   vpnKeyCompressed = vpnKeyCompressed.mid(4);)
// leaving only deflate data (also may be raw or zlib-wrapped).
//
// The "selfhosted" encoding keeps the full qCompress output (4-byte header + deflate).

function compress(buf, level = 8) {
  // qCompress format: 4-byte big-endian uncompressed length + zlib-wrapped deflate
  // Qt's qUncompress expects zlib-wrapped data (with 78 da header and Adler-32 footer),
  // NOT raw deflate. We use deflateSync (not deflateRawSync) to include the zlib wrapper.
  const deflated = zlib.deflateSync(buf, { level });
  const header = Buffer.alloc(4);
  header.writeUInt32BE(buf.length, 0);
  return Buffer.concat([header, deflated]);
}

function decompress(buf) {
  // Try qCompress format: 4-byte BE size + deflate data
  if (buf.length >= 4) {
    const body = buf.subarray(4);
    // Try raw deflate first (current Qt versions)
    try {
      return zlib.inflateRawSync(body);
    } catch {
      // fall through
    }
    // Try zlib-wrapped deflate (older Qt versions, e.g. 4.8.21)
    try {
      return zlib.inflateSync(body);
    } catch {
      // fall through
    }
  }
  // Try raw deflate on full buffer (premium stripped format)
  try {
    return zlib.inflateRawSync(buf);
  } catch {
    // fall through
  }
  // Try zlib-wrapped on full buffer
  try {
    return zlib.inflateSync(buf);
  } catch {
    // fall through
  }
  throw new Error("Failed to decompress data");
}

// ─── Decode a vpn:// key ─────────────────────────────────────────────

/**
 * Decode a vpn:// key.
 * Returns { type, json, raw } where:
 *   - type: "premium" or "selfhosted" or "unknown"
 *   - json: parsed JSON object
 *   - raw: the raw buffer before decompression
 */
function decodeVpnKey(key) {
  let data = key.trim();

  // Strip vpn:// prefix (6 characters: v p n : / /)
  if (data.startsWith("vpn://")) {
    data = data.slice(6);
  }

  if (data.length === 0) {
    throw new Error("Empty decoded data");
  }

  // Validate base64url characters before decoding
  if (!/^[A-Za-z0-9\-_]+$/.test(data)) {
    throw new Error("Invalid base64url encoding");
  }

  // Base64url decode
  let raw;
  try {
    raw = base64urlDecode(data);
  } catch {
    throw new Error("Invalid base64url encoding");
  }

  if (raw.length === 0) {
    throw new Error("Empty decoded data");
  }

  // Check for premium signature (first 4 bytes: 00 00 00 FF)
  const hasSignature =
    raw.length >= 4 &&
    raw[0] === 0x00 &&
    raw[1] === 0x00 &&
    raw[2] === 0x00 &&
    raw[3] === 0xff;

  let compressed;
  let type;

  if (hasSignature) {
    // Premium key: strip 4-byte signature, then zlib decompress
    compressed = raw.subarray(4);
    type = "premium";
  } else {
    // Self-hosted key: raw is already zlib-compressed (with header)
    compressed = raw;
    type = "selfhosted";
  }

  // Decompress
  let jsonStr;
  try {
    jsonStr = decompress(compressed).toString("utf-8");
  } catch {
    // Maybe it's already uncompressed? (some old formats)
    try {
      jsonStr = compressed.toString("utf-8");
      JSON.parse(jsonStr); // validate
    } catch {
      throw new Error("Failed to decompress data");
    }
  }

  // Parse JSON
  let json;
  try {
    json = JSON.parse(jsonStr);
  } catch {
    throw new Error("Decoded data is not valid JSON");
  }

  return { type, json, raw };
}

// ─── Encode a config back to vpn:// key ──────────────────────────────

/**
 * Encode a JSON config object back to a vpn:// key.
 * Automatically detects config type and applies the correct encoding.
 */
function encodeVpnKey(json) {
  const configType = detectConfigType(json);
  const jsonStr = JSON.stringify(json);

  let payload;

  if (
    configType === ConfigType.AmneziaPremiumV1 ||
    configType === ConfigType.AmneziaPremiumV2 ||
    configType === ConfigType.ExternalPremium ||
    configType === ConfigType.AmneziaFreeV3
  ) {
    // Premium-style encoding: escape unicode, compress, strip 4-byte zlib header, prepend signature
    const escaped = escapeUnicode(jsonStr);
    const compressed = compress(Buffer.from(escaped, "utf-8"), 6);
    // Strip first 4 bytes (zlib header: 78 9C ...)
    const stripped = compressed.subarray(4);
    payload = Buffer.concat([AMNEZIA_CONFIG_SIGNATURE, stripped]);
  } else {
    // Self-hosted / native encoding: compress with zlib header, no signature
    payload = compress(Buffer.from(jsonStr, "utf-8"), 8);
  }

  return "vpn://" + base64urlEncode(payload);
}

// ─── Parse QSettings INI file ────────────────────────────────────────

/**
 * Parse AmneziaVPN QSettings INI config file.
 * Returns an array of parsed server objects.
 * The serversList value is stored as @ByteArray(JSON) in the INI file.
 */
function parseConfigFile(content) {
  // Find the serversList line
  // Format: serversList="@ByteArray(<escaped JSON array>)"
  // QSettings INI escaping inside @ByteArray:
  //   \n  -> actual newline (becomes part of JSON whitespace)
  //   \\  -> literal backslash
  //   \"  -> literal quote (ends up as " in JSON)
  // But the JSON itself also uses backslash escaping for its strings.
  // The raw INI bytes have these QSettings escapes applied on top.
  const match = content.match(/serversList="@ByteArray\(([\s\S]*?)\)"\s*(?:\r?\n|$)/);
  if (!match) {
    return [];
  }

  let jsonStr = match[1];

  // QSettings INI unescaping (must process \\ before \n and \")
  // Replace \\ with a placeholder, then handle other escapes, then restore
  jsonStr = jsonStr
    .replace(/\\\\/g, "\x00")   // placeholder for literal backslash
    .replace(/\\n/g, "\n")      // actual newline
    .replace(/\\r/g, "\r")      // carriage return
    .replace(/\\t/g, "\t")      // tab
    .replace(/\\"/g, '"')       // literal quote
    .replace(/\x00/g, "\\");    // restore backslashes

  try {
    const servers = JSON.parse(jsonStr);
    return servers.map((server, index) => ({
      index,
      json: server,
      type: detectConfigType(server),
      typeName: ConfigTypeNames[detectConfigType(server)] || "Unknown",
      name: server.name || server.description || server.displayName || `Server ${index + 1}`,
      hostName: server.hostName || "",
      vpnKey: _generateKeyForServer(server),
    }));
  } catch (e) {
    throw new Error(`Failed to parse servers list: ${e.message}`);
  }
}

function _generateKeyForServer(json) {
  try {
    return encodeVpnKey(json);
  } catch {
    return null;
  }
}

// ─── Read local config file ──────────────────────────────────────────

function readLocalConfig() {
  const fs = require("fs");
  if (!fs.existsSync(CONFIG_PATH)) {
    return [];
  }
  const content = fs.readFileSync(CONFIG_PATH, "utf-8");
  return parseConfigFile(content);
}

module.exports = {
  ConfigType,
  ConfigTypeNames,
  CONFIG_PATH,
  decodeVpnKey,
  encodeVpnKey,
  detectConfigType,
  parseConfigFile,
  readLocalConfig,
  base64urlEncode,
  base64urlDecode,
  compress,
  decompress,
};