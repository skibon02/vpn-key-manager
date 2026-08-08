"use strict";

const assert = require("assert");
const { describe, it } = require("node:test");
const lib = require("./lib.js");

describe("base64url", () => {
  it("roundtrips", () => {
    const data = Buffer.from("Hello, World! VPN key test 12345");
    const encoded = lib.base64urlEncode(data);
    const decoded = lib.base64urlDecode(encoded);
    assert.deepStrictEqual(decoded, data);
  });

  it("handles padding", () => {
    // 1 byte -> padding needed
    const data = Buffer.from([0x41]);
    const encoded = lib.base64urlEncode(data);
    assert(!encoded.includes("="), "base64url should omit padding");
    const decoded = lib.base64urlDecode(encoded);
    assert.deepStrictEqual(decoded, data);
  });
});

describe("compress/decompress", () => {
  it("roundtrips", () => {
    const data = Buffer.from(JSON.stringify({ test: "hello", num: 42 }));
    const compressed = lib.compress(data);
    const decompressed = lib.decompress(compressed);
    assert.deepStrictEqual(decompressed, data);
  });
});

describe("detectConfigType", () => {
  it("detects Premium V2", () => {
    const json = {
      config_version: 2,
      api_config: { service_type: "amnezia-premium" },
    };
    assert.strictEqual(lib.detectConfigType(json), lib.ConfigType.AmneziaPremiumV2);
  });

  it("detects Free V3", () => {
    const json = {
      config_version: 2,
      api_config: { service_type: "amnezia-free" },
    };
    assert.strictEqual(lib.detectConfigType(json), lib.ConfigType.AmneziaFreeV3);
  });

  it("detects External Premium", () => {
    const json = {
      config_version: 2,
      api_config: { service_type: "external-premium" },
    };
    assert.strictEqual(lib.detectConfigType(json), lib.ConfigType.ExternalPremium);
  });

  it("detects SelfHostedAdmin", () => {
    const json = {
      hostName: "example.com",
      userName: "root",
      password: "secret",
      port: 22,
      containers: [{ container: "amnezia-awg" }],
    };
    assert.strictEqual(lib.detectConfigType(json), lib.ConfigType.SelfHostedAdmin);
  });
});

describe("encode/decode roundtrip", () => {
  it("self-hosted config roundtrip", () => {
    const json = {
      description: "Test Server",
      hostName: "vpn.example.com",
      containers: [
        {
          container: "amnezia-awg",
          awg: { port: "12345", transport_proto: "udp" },
        },
      ],
      defaultContainer: "amnezia-awg",
      userName: "root",
      password: "secret",
      port: 22,
    };
    const key = lib.encodeVpnKey(json);
    assert(key.startsWith("vpn://"), "key should start with vpn://");

    const decoded = lib.decodeVpnKey(key);
    assert.strictEqual(decoded.type, "selfhosted");
    assert.deepStrictEqual(decoded.json, json);
  });

  it("premium V2 config roundtrip", () => {
    const json = {
      name: "Premium Server",
      description: "Test",
      config_version: 2,
      api_config: {
        service_type: "amnezia-premium",
        service_protocol: "wireguard",
        user_country_code: "US",
        api_key: "test-api-key-12345",
      },
      auth_data: {
        api_key: "test-api-key-12345",
      },
    };
    const key = lib.encodeVpnKey(json);
    assert(key.startsWith("vpn://"), "key should start with vpn://");

    const decoded = lib.decodeVpnKey(key);
    assert.strictEqual(decoded.type, "premium");

    // Premium keys use unicode escaping which doesn't affect ASCII-only configs
    assert.deepStrictEqual(decoded.json, json);
  });
});

describe("decodeVpnKey", () => {
  it("rejects invalid base64", () => {
    assert.throws(() => lib.decodeVpnKey("vpn://!!!invalid!!!"), /Invalid base64url/);
  });

  it("rejects empty key", () => {
    assert.throws(() => lib.decodeVpnKey(""), /Empty/);
  });
});