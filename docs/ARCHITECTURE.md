# FlowBeam Architecture & Wire Protocol (`v1.0.0`)

FlowBeam bridges remote or local Model Context Protocol (MCP) clients to an authenticated **Google Flow** (`https://flow.google.com/`) browser tab without exposing session cookies, Device Bound Session Credentials (DBSC), or local Chrome debugging ports.

---

## 1. End-to-End Component Topology

```text
+---------------------------------------------------------------------------------------------------+
|                                   AGENT / DEVELOPER ENVIRONMENT                                   |
|                                                                                                   |
|  +---------------------------+     +---------------------------+     +-------------------------+  |
|  | PreInvocation Hook        |     | Stdio MCP / FlowBeam CLI  |     | Native MCP HTTP Client  |  |
|  | scripts/pre-invocation-   |     | src/mcp-stdio.mjs         |     | POST /mcp               |  |
|  | status.mjs (1500ms cap)   |     | bin/flowbeam.mjs          |     | (Spec 2025-03-26)       |  |
|  +-------------+-------------+     +-------------+-------------+     +------------+------------+  |
|                |                                 |                                |               |
|                +----------------+----------------+                                |               |
|                                 | src/client.mjs (FlowBeamClient)                 |               |
+---------------------------------|-------------------------------------------------|---------------+
                                  | HTTPS (Bearer fbm_sess_<48-hex>)                |
                                  v                                                 v
+---------------------------------------------------------------------------------------------------+
|                         CLOUDFLARE WORKER + SQLITE DURABLE OBJECT RELAY                           |
|                                     (packages/relay/src/*)                                        |
|                                                                                                   |
|  Worker Router (index.ts) ---> env.RELAY_DO.getByName("default") ---> FlowBeamRelayDO             |
|                                                                                                   |
|  SQLite Tables (initialized in ctx.blockConcurrencyWhile):                                        |
|   - sessions         (token_hash SHA-256 PK, account_alias, spent_credits, max_credits, expires)  |
|   - telemetry_cache  (sanitized status_snapshot JSON, updated_at -> <20ms GET /v1/status)         |
|   - pending_jobs     (job_id, token_hash, action, reserved_credits, status, result_json)          |
|   - ephemeral_assets (asset_id, content_type, byte_length, sha256_hex, expires_at -> alarm purge) |
|                                                                                                   |
|  Hibernatable WebSocket Server (ctx.acceptWebSocket on GET /v1/ws)                                |
+-------------------------------------------------|-------------------------------------------------+
                                                  ^
                                                  | Outbound WSS TLS 1.3 (ADMIN_PAIRING_SECRET)
                                                  | + Streaming PUT /v1/assets/:assetId
+-------------------------------------------------|-------------------------------------------------+
|                         LOCAL CHROME MV3 EXTENSION (packages/extension/*)                         |
|                                                                                                   |
|  service-worker.js (ES Module)                      popup/popup.{html,css,js}                     |
|   - chrome.alarms (0.5m heartbeat & reconnect)       - Relay URL + Admin Secret setup             |
|   - chrome.storage.{local,session} state             - Checkpoint vs Full-Auto toggle             |
|   - CSPRNG 15-35s jitter & 5/10m burst guard         - UTC Daily Credit Ceiling                   |
|   - 2-strike 403 / CAPTCHA circuit breaker           - 1-click "Mint 4h Agent Token"              |
|                  |                                                                                |
|                  v chrome.tabs / runtime messaging                                                |
|  content-script.js (strictly https://flow.google.com/*)                                           |
|   - requestAnimationFrame-batched DOM inspection                                                  |
|   - 0-credit live balance, model cost & health scraper (sanitizeAccountTelemetry)                 |
|   - Manual Mode (Flow Agent OFF) pre-spend quote reader & generation/export executor              |
+---------------------------------------------------------------------------------------------------+
```

---

## 2. Shared Zero-Trust Wire Protocol (`src/protocol.mjs`)

`src/protocol.mjs` (`PROTOCOL_VERSION = "1.0.0"`) is a zero-dependency ES module shared across Node 22+, Cloudflare Workers, and Chrome MV3. Both the client (`FlowBeamClient`) and the Relay (`FlowBeamRelayDO`) run `validateAgentIntent()` before dispatching any job.

### 2.1 Allowlisted Intent Schema & Anti-Smuggling Rules

Every incoming intent payload must be a plain JSON object whose `action` is one of five allowlisted strings:

1. `flow_status`: `{ action: "flow_status" }`
2. `flow_quote`: `{ action: "flow_quote", mediaType: "image" | "video", prompt: string (1..4000), model: string (2..64), maxCredits: int (0..500), aspectRatio?: "9:16" | "16:9" | "1:1" | "4:5", durationSec?: int (3..15), startFrameAssetId?: string }`
3. `flow_generate`: identical schema to `flow_quote`; executes generation after budget, Checkpoint, burst, and CSPRNG jitter checks.
4. `flow_list_assets`: `{ action: "flow_list_assets", limit: int (1..100, default 20) }`
5. `flow_download_asset`: `{ action: "flow_download_asset", assetId: /^[A-Za-z0-9_-]{3,80}$/, exportTier: "270p_gif" | "720p_original" | "1080p_upscaled" | "4k_upscaled_paid", allowPaid4k: boolean }`

**Explicitly Rejected Keys:** Any payload containing `script`, `eval`, `code`, `selector`, `xpath`, `cookies`, or `url` is immediately rejected at the schema boundary (`Forbidden field "<key>" rejected by zero-trust schema`).

**Paid Export Guard:** `exportTier` defaults to `1080p_upscaled` (`0` Flow credits). Requesting `4k_upscaled_paid` (`50` Flow credits) without `allowPaid4k: true` fails validation before reaching Chrome.

### 2.2 PII-Stripped Telemetry Contract (`sanitizeAccountTelemetry`)

Before any telemetry snapshot leaves the Chrome extension—and again before the Relay caches it—`sanitizeAccountTelemetry()` enforces:

- **Email Stripping:** If `accountAlias` contains `@` (e.g., `creator@example.com`), it is truncated and hashed/masked into an opaque prefix (`ACCT-CRE`). Non-email aliases are stripped to `[A-Za-z0-9_-]{1,24}`.
- **Normalized Structure:**
  ```json
  {
    "protocolVersion": "1.0.0",
    "updatedAt": "2026-12-22T22:00:00.000Z",
    "accountAlias": "FLOW-01",
    "planTier": "ULTRA",
    "autonomyMode": "checkpoint",
    "flowCredits": {
      "remaining": 12450,
      "monthlyAllowance": 15000,
      "lastJobDelta": -20
    },
    "sessionBudget": {
      "spent": 20,
      "limit": 200,
      "ttlSec": 13920
    },
    "dailyBudget": {
      "spent": 40,
      "limit": 500
    },
    "modelsLive": {
      "Nano Banana 2.1": 0,
      "Veo 3.1 - Lite": 10,
      "Veo 3.1 - Fast": 20,
      "Veo 3.1 - Quality": 100
    },
    "health": {
      "tabState": "connected",
      "burst10mCount": 1,
      "burst10mMax": 5,
      "strikes403": 0,
      "maxStrikes403": 2
    }
  }
  ```

### 2.3 Relay HTTP & WebSocket Endpoints

| Endpoint | Auth | Responsibility |
| :--- | :--- | :--- |
| `GET /health` | Public | Liveness check returning `{ ok: true, service: "flowbeam-relay", version: "0.1.0" }`. |
| `POST /v1/sessions` | `Bearer <ADMIN_PAIRING_SECRET>` | Mints `fbm_sess_<48-hex>` via Web Crypto CSPRNG (`DEFAULT_SESSION_TTL_SEC = 14400`, `MAX_SESSION_TTL_SEC = 86400`), persists only `sha256Hex(token)` + `maxSessionCredits` in SQLite, returns raw token once. |
| `GET /v1/ws` | `ADMIN_PAIRING_SECRET` (`Sec-WebSocket-Protocol: flowbeam-v1, flowbeam-secret.<secret>`, `Authorization`, or `x-flowbeam-admin-secret`) | Outbound Chrome MV3 WebSocket upgrade (echoing `flowbeam-v1`); exchanges `status_snapshot` heartbeats, `job_dispatch` intents, and `job_result` completions. |
| `GET /v1/status` | `Bearer fbm_sess_<48-hex>` or `ADMIN_PAIRING_SECRET` | Merges cached `telemetry_cache` snapshot with live SQLite `sessionBudget` (`spent`, `limit`, remaining `ttlSec`) in `<20 ms`. |
| `POST /v1/intents` | `Bearer fbm_sess_<48-hex>` | Validates intent, atomically checks `spent_credits + maxCredits <= max_credits`, dispatches over WebSocket, settles `creditsCharged`, and returns result + `_telemetry`. |
| `PUT /v1/assets/:assetId` | `ADMIN_PAIRING_SECRET` | Receives streamed binary media from Chrome MV3 extension for an active export job. |
| `GET /v1/assets/:assetId` | `Bearer fbm_sess_<48-hex>` | Streams binary media to `FlowBeamClient` with `Content-Type` and SHA-256 integrity metadata. |
| `POST /mcp` | `Bearer fbm_sess_<48-hex>` | Native MCP Streamable HTTP (`2025-03-26`) JSON-RPC 2.0 endpoint (`initialize`, `tools/list`, `tools/call`, `resources/list`, `resources/read` for `flow://account/status`). |

---

## 3. SQLite Durable Object & WebSocket Hibernation

`FlowBeamRelayDO` extends `DurableObject<Env>` from `cloudflare:workers` and routes via `env.RELAY_DO.getByName("default")` (or account alias), providing strict single-threaded transactional consistency per account without external database dependencies.

### 3.1 Schema Initialization & Token Security

Inside `constructor`, `ctx.blockConcurrencyWhile()` initializes four SQLite tables:

- **`sessions`**: Keyed by `token_hash TEXT PRIMARY KEY` (`sha256Hex(token)`). Because raw session tokens are never stored, a read-only database dump cannot be replayed against the Relay. All secret checks use `verifySecretConstantTime()`, hashing both inputs with SHA-256 and comparing fixed 32-byte digests with `crypto.subtle.timingSafeEqual`.
- **`telemetry_cache`**: Stores the most recent sanitized `status_snapshot` emitted by the Chrome extension so `PreInvocation` hooks (`scripts/pre-invocation-status.mjs`) resolve in `<20 ms` without waking the browser DOM on every chat message.
- **`pending_jobs`**: Tracks in-flight RPC intents, reserved credits, and terminal `job_result` payloads across WebSocket hibernation boundaries.
- **`ephemeral_assets`**: Tracks uploaded asset metadata, SHA-256 digests, and short TTL timestamps so `alarm()` purges expired media chunks automatically.

### 3.2 Hibernatable WebSocket API

Rather than holding an in-memory `WebSocket` connection open continuously (which bills wall-clock duration), `FlowBeamRelayDO` accepts the Chrome MV3 socket via `this.ctx.acceptWebSocket(server)` and handles frames in `webSocketMessage()`, `webSocketClose()`, and `webSocketError()`.

- Between jobs, the Durable Object hibernates in memory/SQLite at zero idle compute cost while Cloudflare's edge maintains the underlying TLS TCP connection to Chrome.
- On the Chrome side, MV3 service workers are ephemeral by design; `packages/extension/service-worker.js` registers top-level listeners synchronously, persists operational counters in `chrome.storage.local` / `chrome.storage.session`, and uses a `0.5`-minute `chrome.alarms` heartbeat to verify socket liveness and reconnect cleanly if the service worker restarts.

---

## 4. Chunked Binary Asset Streaming

Generated videos (`Veo 3.1`) and high-resolution upscaled images (`1080p_upscaled`) can span tens of megabytes. Base64-encoding media inside JSON-RPC frames causes severe memory amplification and V8 isolate OOMs. FlowBeam separates control metadata from binary transfer:

1. **Intent Dispatch:** The agent calls `flow_download_asset` with an alphanumeric `assetId` (`/^[A-Za-z0-9_-]{3,80}$/`) and `exportTier` (default `1080p_upscaled`, `0` credits).
2. **Browser Export & Stream Upload:** The extension triggers the matching export tier in Flow, streams the resulting binary blob via HTTP `PUT /v1/assets/:assetId` to the Relay without unbounded `.text()` buffering, and reports `{ assetId, contentType, byteLength, sha256 }` in `job_result`.
3. **Verified Client Pipeline:** `FlowBeamClient.downloadAsset()` (`src/client.mjs`) streams `GET /v1/assets/:assetId` directly to disk through `node:stream/promises` `pipeline()`, computing a streaming SHA-256 digest over every chunk to verify end-to-end byte integrity.
4. **Ephemeral Cleanup:** `FlowBeamRelayDO` schedules a Durable Object `alarm()` that deletes expired rows and binary chunks from `ephemeral_assets`, keeping SQLite storage minimal.

---

## 5. Human Pacing, CSPRNG Jitter & 2-Strike Circuit Breaker

Automated bursts against consumer web sessions risk HTTP `403` throttling or CAPTCHA challenges. FlowBeam enforces multi-layered pacing inside `packages/extension/service-worker.js`:

1. **Unbiased Web Crypto CSPRNG Human Jitter (`15–35s`):**
   Before executing `flow_generate`, the service worker awaits `computeHumanJitterMs(15_000, 35_000)`, drawing entropy from `crypto.getRandomValues(new Uint32Array(1))` (`DEFAULT_JITTER_RANGE_MS`). `Math.random()` is strictly prohibited across auth and pacing modules.
2. **Rolling 10-Minute Burst Window (`MAX_BURST_10M = 5`):**
   Generation timestamps are persisted in `chrome.storage`. If `5` generations have already run within the trailing `600` seconds, new `flow_generate` intents are held or rejected cleanly with updated `health.burst10mCount` telemetry so the agent slows down.
3. **Dual Credit Ceilings + Pre-Spend DOM Quote:**
   - **Relay Ceiling:** `spent_credits + maxCredits <= session.max_credits`.
   - **Extension Daily Ceiling:** `dailySpent + quotedCredits <= dailyLimit` (auto-reset at `00:00 UTC`).
   - **UI Cost Verification (`flow_quote`):** Switches Flow's Manual Mode (`Flow Agent` OFF) to read `"Generating will use <N> credits"` directly from the DOM before committing spend.
4. **2-Strike `403` & CAPTCHA Circuit Breaker (`MAX_CONSECUTIVE_403_STRIKES = 2`):**
   - If the content script detects an interactive CAPTCHA or login wall, `health.tabState` transitions immediately to `captcha_paused` or `login_required`.
   - If `2` consecutive generation requests encounter HTTP `403` / rate-limit errors, `health.tabState` transitions to `circuit_open`.
   - **Zero Automated Bypass:** FlowBeam never attempts to solve, click through, or retry past a CAPTCHA or open circuit breaker. All queued spend is halted until the human user resolves the prompt in their local Chrome tab and resets the breaker in the FlowBeam popup.
