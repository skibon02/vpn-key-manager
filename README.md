# VPN Key Manager

Web app for managing [AmneziaVPN](https://amnezia.org) connection keys.
Decode, inspect, edit, and re-encode `vpn://` keys. Also reads your local
AmneziaVPN config to show all added servers and their shareable keys.

## Project structure

```
vpn-key-manager/
├── flake.nix              # Nix dev shell (nodejs_22)
├── package.json           # npm config, scripts
├── README.md              # This file
├── src/
│   ├── lib.js             # Core library: encode/decode vpn:// keys, parse local config
│   ├── lib.test.js        # 11 tests (node --test)
│   └── server.js          # HTTP server (Express-free, uses built-in http module)
└── public/
    └── index.html         # Single-page web UI (vanilla JS, no framework)
```

Architecture:
- `lib.js` is the pure logic — no I/O except `readLocalConfig()` which reads a file
- `server.js` is a thin HTTP wrapper around `lib.js` with 3 JSON API endpoints
- `index.html` is a static SPA that calls the API endpoints
- No build step, no TypeScript, no framework — just Node.js + vanilla JS

## How AmneziaVPN keys work

### Local storage format (Linux)

Server configurations are stored in a Qt QSettings INI file:

```
~/.config/AmneziaVPN.ORG/AmneziaVPN.conf
```

The key `Servers/serversList` contains a JSON array of all added servers,
stored as a QSettings `@ByteArray(...)` value. On Linux, this is stored
**in plain text** — encryption via qtkeychain is disabled on Linux desktop
(see `secureQSettings.cpp` line 203-206: `#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID) return false;`).

#### QSettings INI escaping inside @ByteArray

The JSON inside `@ByteArray(...)` has QSettings INI-level escaping applied:

| INI escape | Becomes |
|-----------|---------|
| `\\` | literal backslash `\` |
| `\"` | literal quote `"` |
| `\n` | actual newline (LF) |
| `\r` | carriage return |
| `\t` | tab |

Example raw INI line:
```
serversList="@ByteArray([\n    {\n        \"containers\": [...]\n    }\n])"
```

After unescaping, this becomes valid JSON:
```json
[
    {
        "containers": [...]
    }
]
```

The unescaping must process `\\` before `\n` and `\"` to avoid corrupting
JSON's own backslash escapes (e.g., `\"` in JSON strings).

### Config types

Detected from `config_version` and `api_config.service_type` fields
(matching `serverConfigUtils.cpp`):

| Type | Enum | Detection |
|------|------|-----------|
| `AmneziaPremiumV1` | 2 | `config_version=1`, endpoint contains `api.amnezia.org` |
| `AmneziaPremiumV2` | 3 | `config_version=2`, `service_type=amnezia-premium` |
| `AmneziaFreeV2` | 0 | `config_version=1`, endpoint contains `free.amnezia.org` |
| `AmneziaFreeV3` | 1 | `config_version=2`, `service_type=amnezia-free` |
| `ExternalPremium` | 5 | `config_version=2`, `service_type=external-premium` |
| `SelfHostedAdmin` | 8 | No API config, has `userName`/`password`/`port` (SSH creds) |
| `SelfHostedUser` | 9 | No API config, has `hostName` but no SSH creds |
| `Native` | 10 | Has `isThirdPartyConfig=true` in any container |

### qCompress format (Qt's compression)

Qt's `qCompress()` produces a custom format (NOT standard zlib):

```
[4 bytes: big-endian uint32 uncompressed_size] + [raw deflate data]
```

Qt's `qUncompress()` reads this format back. The raw deflate data has NO
zlib wrapper (no 2-byte header, no Adler-32 checksum). It's pure RFC 1951
deflate, which Node.js exposes as `zlib.deflateRawSync()` / `zlib.inflateRawSync()`.

### vpn:// key encoding — two pipelines

The encoding differs based on config type. Source: `apiUtils.cpp`
(premium) and `exportController.cpp` (self-hosted).

#### Premium / API keys (Premium V1, Premium V2, External Premium, Free V3)

Source: `apiUtils.cpp` lines 208-214 (`getPremiumV1VpnKey`) and 256-262 (`getPremiumV2VpnKey`).

```
1. Serialize config subset to JSON string
2. Escape non-ASCII chars as \uXXXX (escapeUnicode function)
3. qCompress with level 6 → [4-byte BE size] + [raw deflate]
4. Strip first 4 bytes (the qCompress size header) → raw deflate only
5. Prepend 4-byte signature: 00 00 00 FF
6. Base64url encode (no padding, QByteArray::Base64UrlEncoding)
7. Wrap in "vpn://" prefix
```

Result: `vpn://<base64url(0x000000FF + raw_deflate(escaped_json))>`

The signature `00 00 00 FF` comes from `AMNEZIA_CONFIG_SIGNATURE` defined as
`QByteArray::fromHex("000000ff")` in `apiUtils.cpp` line 15.

The premium V1 key includes fields: `name`, `description`, `config_version`,
`protocol`, `api_endpoint`, `api_key`.

The premium V2 key includes: `name`, `description`, `config_version`,
`api_config: { service_type, service_protocol, user_country_code }`,
`auth_data: { api_key }`.

#### Self-hosted / Native keys

Source: `exportController.cpp` lines 363-366 (`generateVpnUrl`).

```
1. Serialize full config to JSON string
2. qCompress with level 8 → [4-byte BE size] + [raw deflate]
3. Base64url encode (no padding, QByteArray::Base64UrlEncoding | OmitTrailingEquals)
4. Wrap in "vpn://" prefix
```

Result: `vpn://<base64url(qCompress(json))>`

No signature, no unicode escaping, the full qCompress output is kept.

### Decoding (importController.cpp lines 166-174)

```cpp
config.replace("vpn://", "");
QByteArray ba = QByteArray::fromBase64(config.toUtf8(),
    QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
QByteArray baUncompressed = qUncompress(ba);
if (!baUncompressed.isEmpty()) {
    ba = baUncompressed;
}
config = ba;
configType = checkConfigFormat(config);
```

The decoding logic:
1. Strip `vpn://` prefix
2. Base64url decode
3. Try `qUncompress()` — if the data has the qCompress 4-byte header, it succeeds
4. If `qUncompress` fails (e.g., premium keys with the signature), the raw bytes
   are treated as uncompressed JSON
5. Parse JSON and detect config type

The signature check is **implicit**: premium keys have `00 00 00 FF` instead of
a valid qCompress size header, so `qUncompress` fails, and the code falls through
to treating it as plain JSON. But since the premium key has the signature prepended
and the qCompress header stripped, it's actually raw deflate — which means the
import controller would NOT be able to decode premium keys from `vpn://` format
correctly on its own. The premium `vpn://` keys are decoded by the API server,
not by the client's import controller.

### Key source files in amnezia-client

| File | Purpose |
|------|---------|
| `client/core/utils/api/apiUtils.cpp` | `getPremiumV1VpnKey()`, `getPremiumV2VpnKey()` — premium key encoding with signature + unicode escape |
| `client/core/controllers/selfhosted/exportController.cpp` | `generateVpnUrl()` — self-hosted key encoding (line 363-366) |
| `client/core/controllers/selfhosted/importController.cpp` | `extractConfigFromData()` — key decoding (line 166-174) |
| `client/core/repositories/secureServersRepository.cpp` | Local storage — JSON array in QSettings under `Servers/serversList` |
| `client/secureQSettings.cpp` | AES-256-CBC encryption wrapper (disabled on Linux, line 203-206) |
| `client/core/utils/constants/configKeys.h` | All JSON field name constants (`hostName`, `containers`, `last_config`, etc.) |
| `client/core/utils/constants/apiKeys.h` | API-specific field name constants (`vpn_key`, `api_config`, `service_type`, etc.) |
| `client/core/utils/serverConfigUtils.cpp` | Config type detection from JSON (`configTypeFromJson`) |
| `client/core/models/api/apiV2ServerConfig.h` | `ApiV2ServerConfig` struct — `vpnKey()`, `toJson()`, `fromJson()` |
| `client/core/models/api/apiConfig.h` | `ApiConfig` struct — holds `vpnKey`, `serviceType`, etc. |

## Running

```bash
# Enter nix dev shell
nix develop

# Install dependencies (only express)
npm install

# Start the server
npm start
# → http://localhost:3456

# Run tests
npm test
# → 11 tests, all passing
```

## API endpoints

### `POST /api/decode`

Decode a `vpn://` key or raw JSON config.

Request:
```json
{"key": "vpn://AAAAXkWKOw6AIAxA79JZOQ..."}
```

Response:
```json
{
  "ok": true,
  "type": "selfhosted",
  "configType": 8,
  "configTypeName": "Self-Hosted Admin",
  "json": { "description": "...", "containers": [...] },
  "reEncoded": "vpn://AAAAXkWKOw6AIAxA79JZOQ..."
}
```

### `POST /api/encode`

Encode a JSON config to a `vpn://` key. Automatically detects config type
and applies the correct encoding pipeline.

Request:
```json
{"json": {"description": "My Server", "containers": [...]}}
```

Response:
```json
{"ok": true, "key": "vpn://AAAAXkWKOw6AIAxA79JZOQ..."}
```

### `GET /api/local-servers`

Read the local AmneziaVPN config file and return all servers with their
shareable keys.

Response:
```json
{
  "ok": true,
  "configPath": "/home/user/.config/AmneziaVPN.ORG/AmneziaVPN.conf",
  "servers": [
    {
      "index": 0,
      "name": "My Server",
      "type": 8,
      "typeName": "Self-Hosted Admin",
      "hostName": "123.456.789.0",
      "vpnKey": "vpn://AAAA...",
      "json": { ... }
    }
  ]
}
```

## Web UI

Three tabs:

1. **Decode & Edit** — paste a `vpn://` key or JSON, see it decoded,
   edit the JSON inline with live validation, re-encode back to `vpn://`
2. **Local Servers** — loads all servers from your AmneziaVPN config,
   shows shareable keys with one-click copy, "Edit & Re-encode" button
   jumps to the Decode tab with that server's JSON
3. **Encode New** — paste any server JSON, encode it to `vpn://` format

## License

MIT