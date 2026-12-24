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
|   - ws_nonces        (nonce PK, expires_at_ms -> HMAC replay guard, alarm purge)                  |
|   - auth_failures    (bucket_min PK, fail_count -> HTTP 429 brute-force limiter, alarm purge)     |
|                                                                                                   |
|  Hibernatable WebSocket Server (ctx.acceptWebSocket on GET /v1/ws)                                |
+-------------------------------------------------|-------------------------------------------------+
                                                  ^
                                                  | Outbound WSS TLS 1.3 (flowbeam-hmac ticket)
                                                  | + Streaming PUT /v1/assets/:assetId (SHA-256)
+-------------------------------------------------|-------------------------------------------------+
|                         LOCAL CHROME MV3 EXTENSION (packages/extension/*)                         |
|                                                                                                   |
|  service-worker.js (ES Module)                      popup/popup.{html,css,js}                     |
|   - chrome.alarms (0.5m heartbeat & reconnect)       - Relay URL + Admin Secret setup             |
|   - chrome.storage.{local,session} state             - Checkpoint vs Full-Auto toggle             |
|   - CSPRNG 15-35s jitter & 5/10m burst guard         - UTC Daily Credit Ceiling                   |
|   - 2-strike 403 / CAPTCHA circuit breaker           - 1-click "Mint 4h Agent Token"              |
|   - isTrustedExtensionSender (popup vs content)                                                   |
|                  |                                                                                |
|                  v chrome.tabs / runtime messaging (sender.id === runtime.id && !sender.tab)      |
|  content-script.js (strictly https://flow.google.com/*)                                           |
|   - requestAnimationFrame-batched DOM inspection                                                  |
|   - 0-credit live balance, model cost & health scraper (sanitizeAccountTelemetry)                 |
|   - isAllowedFlowMediaUrl SSRF allowlist + post-redirect check + 50 MB export cap                 |
+---------------------------------------------------------------------------------------------------+
```

---

## 2. Shared Zero-Trust Wire Protocol (`src/protocol.mjs`)

`src/protocol.mjs` (`PROTOCOL_VERSION = "1.0.0"`) is a zero-dependency ES module shared across Node 22+, Cloudflare Workers, and Chrome MV3. Both the client (`FlowBeamClient`) and the Relay (`FlowBeamRelayDO`) run `validateAgentIntent()` before dispatching any job.

### 2.1 Allowlisted Intent Schema & Anti-Smuggling Rules

Every incoming intent payload must be a plain JSON object whose `action` is one of five allowlisted strings:

1. `flow_status`: `{ action: "flow_status" }`
2. `flow_quote`: `{ action: "flow_quote", mediaType: "image" | "video", prompt: string (1..4000), model: string (2..64), maxCredits: int (0..500), aspectRatio?: "9:16" | "16:9" | "1:1" | "4:5", durationSec?: int (3..15), startFrameAssetId?: /^[A-Za-z0-9_-]{3,80}$/, referenceAssetIds?: string[1..3] (/^[A-Za-z0-9_-]{3,80}$/) }`
3. `flow_generate`: identical schema to `flow_quote`; executes generation after fail-closed project asset attachment, budget, Checkpoint, burst, and CSPRNG jitter checks.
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
| `GET /v1/ws` | `ADMIN_PAIRING_SECRET` (HMAC ticket `flowbeam-hmac.<ts>.<nonce>.<sig>`, legacy `flowbeam-secret.<secret>`, `Authorization`, or `x-flowbeam-admin-secret`) | Outbound Chrome MV3 WebSocket upgrade (echoing `flowbeam-v1`) after CSWSH `Origin` validation; exchanges `status_snapshot` heartbeats, `job_dispatch` intents, and `job_result` completions. |
| `GET /v1/status` | `Bearer fbm_sess_<48-hex>` or `ADMIN_PAIRING_SECRET` | Merges cached `telemetry_cache` snapshot with live SQLite `sessionBudget` (`spent`, `limit`, remaining `ttlSec`) in `<20 ms`. |
| `POST /v1/intents` | `Bearer fbm_sess_<48-hex>` | Validates intent, reserves credit ceiling and concurrent cap (`MAX_CONCURRENT_JOBS = 8`) atomically via `transactionSync`, dispatches over WebSocket, settles `creditsCharged`, and returns result + `_telemetry`. |
| `PUT /v1/assets/:assetId` | `ADMIN_PAIRING_SECRET` | Receives streamed binary media (`<= 50 MB`) from Chrome MV3 extension, verifies full-stream `x-flowbeam-sha256` (HTTP `422` + chunk cleanup on mismatch), and persists metadata. |
| `GET /v1/assets/:assetId` | `Bearer fbm_sess_<48-hex>` | Streams binary media to `FlowBeamClient` with `Content-Type` and `x-flowbeam-sha256` integrity metadata. |
| `POST /mcp` | `Bearer fbm_sess_<48-hex>` | Native MCP Streamable HTTP (`2025-03-26`) JSON-RPC 2.0 endpoint (`MAX_JSONRPC_BATCH = 20`; `initialize`, `tools/list`, `tools/call`, `resources/list`, `resources/read` for `flow://account/status`). |

### 2.4 Environment Variables, Hardened Headers & Client/Stdio Limits

- **Configuration Variables:** `ADMIN_PAIRING_SECRET` (Worker secret & extension pairing), optional `ALLOWED_EXTENSION_IDS` (comma-separated 32-char `[a-p]{32}` Chrome extension IDs pinned for CSWSH & CORS), `FLOWBEAM_RELAY_URL`, `FLOWBEAM_RELAY_TOKEN`, and optional `FLOWBEAM_DOWNLOAD_DIR` (extra allowed root for MCP downloads).
- **HMAC-SHA256 WebSocket Tickets (`ws_nonces`):** `service-worker.js` calls `mintWsHmacSubprotocol()` to sign `"flowbeam-ws-v1:" + tsMs + ":" + nonceHex` with a 16-byte CSPRNG nonce (`flowbeam-hmac.<ts>.<nonce>.<sig>`). The Relay checks `±300_000 ms` freshness, rejects replayed nonces via SQLite `ws_nonces` (TTL `600_000 ms`), and retains legacy `flowbeam-secret.` fallback for backward compatibility. `service-worker.js` omits redundant `x-flowbeam-admin-secret` headers on `POST /v1/sessions` and `PUT /v1/assets/:assetId` (sending `Authorization: Bearer` only).
- **CSWSH & Brute-Force Protection:** `isAllowedExtensionOrigin()` accepts only `^chrome-extension://([a-p]{32})$` (and checks membership in `ALLOWED_EXTENSION_IDS` when configured); disallowed `Origin` headers on `GET /v1/ws` return HTTP `403`. Failed authentication attempts across `/v1/sessions`, `/v1/ws`, `/v1/status`, `/v1/intents`, `/v1/assets/`, and `/mcp` increment `auth_failures` per minute bucket; `>= 10` failures return HTTP `429` (`Retry-After: 60`).
- **Hardened Relay Response Headers:** Every Relay response emits `Strict-Transport-Security: max-age=63072000; includeSubDomains`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, and `Vary: Origin`.
- **Client TLS & Stdio Limits:** `isAllowedRelayOriginUrl()` (`src/client.mjs`) rejects non-loopback `http:` Relay URLs with `INSECURE_RELAY_URL` (`http:` allowed only on `127.0.0.1`, `localhost`, `[::1]`, `::1`). `startMcpStdioServer()` (`src/mcp-stdio.mjs`) caps single JSON-RPC lines at `131_072` bytes (`128 KB`) and batch arrays at `<= 20` items (returning JSON-RPC `-32600`).

---

## 3. SQLite Durable Object & WebSocket Hibernation

`FlowBeamRelayDO` extends `DurableObject<Env>` from `cloudflare:workers` and routes via `env.RELAY_DO.getByName("default")` (or account alias), providing strict single-threaded transactional consistency per account without external database dependencies.

### 3.1 Schema Initialization, Atomic Reservation & Token Security

Inside `constructor`, `ctx.blockConcurrencyWhile()` initializes six SQLite tables:

- **`sessions`**: Keyed by `token_hash TEXT PRIMARY KEY` (`sha256Hex(token)`). Because raw session tokens are never stored, a read-only database dump cannot be replayed against the Relay. All secret checks use `verifySecretConstantTime()`, hashing both inputs with SHA-256 and comparing fixed 32-byte digests with `crypto.subtle.timingSafeEqual`.
- **`telemetry_cache`**: Stores the most recent sanitized `status_snapshot` emitted by the Chrome extension so `PreInvocation` hooks (`scripts/pre-invocation-status.mjs`) resolve in `<20 ms` without waking the browser DOM on every chat message.
- **`pending_jobs`**: Tracks in-flight RPC intents, reserved credits, and terminal `job_result` payloads across WebSocket hibernation boundaries. On `POST /v1/intents`, credit-sum verification, the concurrent job cap (`MAX_CONCURRENT_JOBS = 8`), and row insertion execute atomically inside `this.ctx.storage.transactionSync(...)`.
- **`ephemeral_assets`**: Tracks uploaded asset metadata, SHA-256 digests, and short TTL timestamps so `alarm()` purges expired media chunks automatically.
- **`ws_nonces`**: Stores recently consumed HMAC-SHA256 WebSocket handshake nonces (`expires_at_ms`) with index `idx_ws_nonces_expires` to block ticket replay attacks; expired rows are purged by `alarm()`.
- **`auth_failures`**: Tracks per-minute failed authentication counts (`bucket_min`) to enforce HTTP `429` brute-force throttling; buckets older than 5 minutes are purged by `alarm()`.

### 3.2 Hibernatable WebSocket API

Rather than holding an in-memory `WebSocket` connection open continuously (which bills wall-clock duration), `FlowBeamRelayDO` accepts the Chrome MV3 socket via `this.ctx.acceptWebSocket(server)` and handles frames in `webSocketMessage()`, `webSocketClose()`, and `webSocketError()`.

- Between jobs, the Durable Object hibernates in memory/SQLite at zero idle compute cost while Cloudflare's edge maintains the underlying TLS TCP connection to Chrome.
- On the Chrome side, MV3 service workers are ephemeral by design; `packages/extension/service-worker.js` registers top-level listeners synchronously, persists operational counters in `chrome.storage.local` / `chrome.storage.session`, and uses a `0.5`-minute `chrome.alarms` heartbeat to verify socket liveness and reconnect cleanly if the service worker restarts.

---

## 4. Chunked Binary Asset Streaming & Output Confinement

Generated videos (`Veo 3.1`) and high-resolution upscaled images (`1080p_upscaled`) can span tens of megabytes. Base64-encoding media inside JSON-RPC frames causes severe memory amplification and V8 isolate OOMs. FlowBeam separates control metadata from binary transfer:

1. **Intent Dispatch:** The agent calls `flow_download_asset` with an alphanumeric `assetId` (`/^[A-Za-z0-9_-]{3,80}$/`) and `exportTier` (default `1080p_upscaled`, `0` credits).
2. **SSRF-Guarded Browser Export & Stream Upload:** `content-script.js` validates the export URL and post-redirect `resp.url` through `isAllowedFlowMediaUrl()` (same-origin `blob:` or HTTPS on `flow.google.com`, `*.googleusercontent.com`, `*.googleapis.com`, `*.ggpht.com`, `*.gstatic.com`; otherwise `UNSAFE_MEDIA_ORIGIN`) and enforces `MAX_EXPORT_BYTES = 50 * 1024 * 1024` (`ASSET_TOO_LARGE`). The extension streams the binary blob via HTTP `PUT /v1/assets/:assetId` with `x-flowbeam-sha256`; the Relay verifies the full-stream SHA-256 digest and rejects mismatches with HTTP `422` (deleting uploaded chunks).
3. **Verified Client Pipeline:** `FlowBeamClient.downloadAsset()` (`src/client.mjs`) streams `GET /v1/assets/:assetId` through `node:stream/promises` `pipeline()`, verifying `x-flowbeam-sha256` (or `intentResult.sha256`); on mismatch, it unlinks the temp file and throws `INTEGRITY_MISMATCH`.
4. **MCP Output Path Sandbox:** `resolveSafeMcpOutputPath()` (`src/mcp-stdio.mjs`) confines `flow_download_asset` outputs to canonical `os.tmpdir()`, `cwd`, or `FLOWBEAM_DOWNLOAD_DIR`, resolves symlinks via `fs.realpathSync`, blocks `..` traversal and dot-segments (`.git`, `.githooks`, `.ssh`, `.env`, etc.), and allows only media extensions (`.mp4`, `.webm`, `.gif`, `.png`, `.jpg`, `.jpeg`, `.webp`, `.bin`), rejecting unsafe targets with `UNSAFE_OUTPUT_PATH`.
5. **Ephemeral Cleanup:** `FlowBeamRelayDO` schedules a Durable Object `alarm()` that deletes expired rows and binary chunks from `ephemeral_assets`, `ws_nonces`, and `auth_failures`, keeping SQLite storage minimal.

---

## 5. Human Pacing, CSPRNG Jitter & 2-Strike Circuit Breaker

Automated bursts against consumer web sessions risk HTTP `403` throttling or CAPTCHA challenges. FlowBeam enforces multi-layered pacing inside `packages/extension/service-worker.js`:

1. **Unbiased Web Crypto CSPRNG Human Jitter (`15–35s`):**
   Before executing `flow_generate`, the service worker awaits `computeHumanJitterMs(15_000, 35_000)`, drawing entropy from `crypto.getRandomValues(new Uint32Array(1))` (`DEFAULT_JITTER_RANGE_MS`). `Math.random()` is strictly prohibited across auth and pacing modules.
2. **Rolling 10-Minute Burst Window (`MAX_BURST_10M = 5`):**
   Generation timestamps are persisted in `chrome.storage`. If `5` generations have already run within the trailing `600` seconds, new `flow_generate` intents are held or rejected cleanly with updated `health.burst10mCount` telemetry so the agent slows down.
3. **Dual Credit Ceilings + Pre-Spend DOM Quote:**
   - **Relay Ceiling:** `spent_credits + maxCredits <= session.max_credits` (plus `MAX_CONCURRENT_JOBS = 8` checked atomically in `transactionSync`).
   - **Extension Daily Ceiling:** `dailySpent + quotedCredits <= dailyLimit` (auto-reset at `00:00 UTC`).
   - **UI Cost Verification (`flow_quote`):** Switches Flow's Manual Mode (`Flow Agent` OFF) to read `"Generating will use <N> credits"` directly from the DOM before committing spend.
4. **2-Strike `403` & CAPTCHA Circuit Breaker (`MAX_CONSECUTIVE_403_STRIKES = 2`):**
   - If the content script detects an interactive CAPTCHA or login wall, `health.tabState` transitions immediately to `captcha_paused` or `login_required`.
   - If `2` consecutive generation requests encounter HTTP `403` / rate-limit errors, `health.tabState` transitions to `circuit_open`.
   - **Zero Automated Bypass:** FlowBeam never attempts to solve, click through, or retry past a CAPTCHA or open circuit breaker. All queued spend is halted until the human user resolves the prompt in their local Chrome tab and resets the breaker in the FlowBeam popup.

---

## 6. Intra-Extension Sender Isolation & Repository Security Gate

1. **Extension Privilege Separation:** `service-worker.js` exports `isTrustedExtensionSender(sender, expectedRole)` enforcing strict sender context before processing messages: `'popup'` actions require `sender.id === chrome.runtime.id`, `!sender.tab`, and `sender.url` under `chrome.runtime.getURL('popup/')`; `'flow_content'` telemetry requires `sender.id === chrome.runtime.id` and `sender.tab.url` under `https://flow.google.com/`. Unauthorized senders receive `FORBIDDEN_SENDER`. `content-script.js` accepts incoming messages only when `sender.id === chrome.runtime.id && !sender.tab`.
2. **Scalable Security Gate (`scripts/security-check.mjs`):** Audits source hygiene, MV3 permissions/CSP, secrets, workstation paths, and Git history using a `32 MB` `maxBuffer` on `git log` so repositories exceeding `1,000+` commits scan cleanly without hitting Node's default `1 MB` `ENOBUFS` overflow.

---

## 7. Background-Tab Autonomy, Sticky Project Pinning & Fail-Closed Asset Attachment (`v0.1.12`–`v0.1.13`)

### 7.1 Sticky `/project/*` Tab Pinning & Offline Auto-Open (`service-worker.js`)
- **Sticky Selection (`selectStickyFlowTab`):** `chrome.storage.session` persists `pinnedFlowTabId` and `pinnedFlowProjectUrl`. Once a `/project/*` canvas tab is pinned, opening or focusing additional Flow tabs will neither override telemetry nor steal in-flight generation jobs. If a home route was initially pinned and a `/project/*` tab becomes available, the pin upgrades automatically; if the pinned tab closes (`chrome.tabs.onRemoved`), selection fails over to the next open `/project/*` tab. Users can switch the target tab manually via **Pin Active Tab** (`PIN_ACTIVE_FLOW_TAB`) in the popup.
- **Background Auto-Launch (`autoCreateBackgroundTab`):** When zero `https://flow.google.com/*` tabs are open in an awake Chrome profile, non-status intents (`flow_quote`, `flow_generate`, `flow_list_assets`, `flow_download_asset`) invoke `chrome.tabs.create({ url: pinnedFlowProjectUrl || "https://flow.google.com/fx/tools/flow", active: false })`, wait for tab load completion without stealing window focus, and inject/connect `content-script.js`.

### 7.2 Fail-Closed `startFrameAssetId` & `referenceAssetIds` Composer Attachment (`content-script.js`)
- **Static-First Pipeline:** Supports the **Style Bible -> Character & Set Static Anchors (`Nano Banana 2.1`, `0` cr) -> Per-Shot Static Keyframes (`0` cr + `referenceAssetIds`) -> Video (`Veo 3.1` + `startFrameAssetId` / `referenceAssetIds`)** workflow, capping `referenceAssetIds` at `MAX_REFERENCE_ASSETS = 3` (`--ref <id>` in CLI).
- **Virtualized Canvas Lookup & DOM Attachment (`attachProjectAssetsToComposer`):** Before populating prompt text, `populateComposerFields()` clears residual unsubmitted media chips (`clearComposerMediaAttachments()`), sweeps Flow's virtualized scroll container (`locateProjectCardOnGrid`) to mount each requested `assetId` card, attaches it via tile hover/overflow controls (`Animate` / `Use as start frame` / `Add to prompt` / `Reference`), composer slot/picker (`Start frame` / `Add frame` / `Ingredients` / `+` — explicitly skipping native OS `<input type="file">` controls), or `DragEvent` dropzone fallback, and verifies that an attachment chip/thumbnail mounted inside `findComposerContainer()`.
- **Fail-Closed Credit Protection:** If a requested tile is absent from the project canvas, `handleFlowQuote` / `handleFlowGenerate` aborts immediately with `START_FRAME_NOT_FOUND` or `REFERENCE_ASSET_NOT_FOUND`; if the tile is present but composer attachment cannot be verified, it aborts with `ASSET_ATTACHMENT_FAILED`. Prompt insertion via `FLOW_PROSEMIRROR_OP` (`set_prompt`) preserves all leading non-text inline command and attachment chips.

### 7.3 Capability & Human-Boundary Matrix
- **100% Autonomous in Background Tabs:** Sticky `/project/*` tab pinning, unfocused background tab auto-creation (when Chrome is open and signed in), ProseMirror `/image` / `/video` / `/animate` mode switching, virtualized grid asset lookup, `startFrameAssetId` + `referenceAssetIds` (`1..3`) attachment, live credit quoting, `Full-Auto` budgeted generation, and `1080p_upscaled` SHA-256 export streaming.
- **Intentional Human-Only / UI Boundaries:** Initial Google sign-in and expired session re-authentication (`login_required`), visible anti-bot / reCAPTCHA challenge completion (`captcha_paused`), `Checkpoint` spend approvals, `2`-strike `403` circuit-breaker review/reset (`circuit_open`), waking a powered-off host machine with zero Chrome process running, and interactive multi-clip timeline extension (`extendAssetId` / Scene Builder).

