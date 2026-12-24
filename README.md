<div align="center">
  <img src="./assets/logo.svg" alt="FlowBeam Logo" width="88" height="88" />

  # FlowBeam

  **Beam your local Google Flow (`Veo 3.1`, `Omni 1.2`, `Nano Banana`) session and credits to any remote cloud VM or local MCP agent — zero cookies, zero DBSC keys, and zero local debug ports ever leave your browser.**

  [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
  [![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22.0.0-brightgreen.svg)](./package.json)
  [![Security: Zero Cookie Exfiltration](https://img.shields.io/badge/security-zero--cookie--exfiltration-00b4d8.svg)](./SECURITY.md)
  [![CI](https://github.com/Vicuko/flowbeam/actions/workflows/ci.yml/badge.svg)](https://github.com/Vicuko/flowbeam/actions/workflows/ci.yml)

  <br />

  [![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/Vicuko/flowbeam/tree/main/packages/relay)
</div>

---

FlowBeam is a self-hosted, zero-trust **Model Context Protocol (MCP)** bridge (`2025-03-26`) and live credit telemetry toolkit for **Google Flow** (`https://flow.google.com/`). It pairs a narrowly scoped **Manifest V3 Chrome Extension** running in your local browser with a private, single-tenant **Cloudflare Worker + SQLite Durable Object Relay** so MCP-compatible IDEs, CLIs, and remote cloud sandboxes can quote costs, generate images and videos, and stream `1080p` assets without ever touching your Google authentication cookies or exposing local ports.

---

## Why FlowBeam?

| Approach | Works in Remote Cloud VMs? | Uses Included Monthly Flow Credits? | Credential & Ban Risk | Budget & Pacing Controls |
| :--- | :---: | :---: | :--- | :--- |
| **FlowBeam** *(Self-Hosted Relay + MV3 Extension)* | **Yes** *(Outbound `wss://` + MCP HTTP/stdio)* | **Yes** *(Live credit readout + `0-cr` tiers)* | **Minimal** *(Zero cookies/DBSC keys leave Chrome; CSPRNG jitter + 2-strike breaker)* | **Enforced** *(Per-session & daily caps, `flow_quote`, `Checkpoint` mode)* |
| **Local CDP / Playwright DOM Scrapers** | **No** *(Requires awake local desktop & `:9333` debug port)* | Yes | **High** *(Open `--remote-debugging-port` exposes entire browser profile)* | None *(Unbounded scripts easily trigger `403` rate limits)* |
| **Prompt-Only Built-In Browser Packs** | **No** *(Remote sandboxes block interactive Google 2FA/DBSC login)* | Yes *(Local desktop only)* | Medium *(Full page DOM context exposed to agent prompts)* | Manual prompt instructions only |
| **Third-Party Commercial Cookie Proxies** | Yes | Yes | **Critical** *(Exfiltrates Google session cookies to third-party servers; high ban & theft risk)* | Opaque third-party middleman |
| **Official Cloud APIs** | Yes | **No** *(Separate pay-as-you-go cloud API billing)* | Low *(Scoped API keys)* | Cloud billing quotas only |

---

## Architecture

```text
+-----------------------------------+          +----------------------------------------+          +-----------------------------------------+
|   Remote Agent / Cloud VM / CLI   |          |   Private Cloudflare Worker + SQLite   |          |   Chrome MV3 Extension (Local Desktop)  |
|                                   |          |      Durable Object (FlowBeamRelay)    |          |      Host: https://flow.google.com/*    |
|  - MCP Streamable HTTP (/mcp)     |  HTTPS   |                                        |   WSS    |                                         |
|  - MCP stdio (npx flowbeam mcp)   | <======> |  - SHA-256 hashed fbm_sess_<48-hex>    | <======> |  - Outbound-only WebSocket (/v1/ws)     |
|  - PreInvocation 1-line banner    |  Bearer  |  - Strict 5-action intent validator    |  TLS 1.3 |  - Checkpoint / Full-Auto queue         |
|  - Encrypted secret env vars      |  Token   |  - Atomic SQLite session credit cap    |          |  - CSPRNG 15-35s jitter & 5/10m cap     |
|                                   |          |  - <20ms cached PII-free telemetry     |          |  - 2-strike 403 / CAPTCHA breaker       |
|  NEVER SEES:                      |          |  - Ephemeral streaming asset buffer    |          |  LOCKED INSIDE CHROME:                  |
|  x Google cookies or DBSC keys    |          |    purged automatically via alarm()    |          |  * Google cookies & DBSC hardware keys  |
|  x Raw email or local storage     |          |                                        |          |  * accounts.google.com & user email     |
|  x Arbitrary DOM / JS eval()      |          |                                        |          |  * Manual CAPTCHA & login control       |
+-----------------------------------+          +----------------------------------------+          +-----------------------------------------+
```

Deep protocol and storage internals are documented in [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md).

---

## 3-Minute Quickstart

### Step 1: 1-Click Deploy Your Private Cloudflare Relay (`$0/mo` Free Tier)

Deploy `packages/relay` to your own Cloudflare Workers account (uses SQLite-backed Durable Objects included on the Cloudflare Workers Free plan):

1. Click **[Deploy to Cloudflare](https://deploy.workers.cloudflare.com/?url=https://github.com/Vicuko/flowbeam/tree/main/packages/relay)**, or deploy from a local clone:
   ```bash
   cd packages/relay
   npm install
   npx wrangler deploy
   ```
2. Set a strong 32-byte `ADMIN_PAIRING_SECRET` (used solely by your Chrome extension to pair with your relay and mint short-lived agent tokens):
   ```bash
   openssl rand -hex 32 | npx --prefix packages/relay wrangler secret put ADMIN_PAIRING_SECRET
   ```
3. Verify your relay is online:
   ```bash
   curl -s https://flowbeam-relay.<your-subdomain>.workers.dev/health
   # {"ok":true,"service":"flowbeam-relay","version":"0.1.0"}
   ```

### Step 2: Load the Chrome MV3 Extension & Mint a 4h Agent Token

> **Recommended Account Isolation:** Run FlowBeam inside a dedicated Chrome profile signed into an isolated **Google One Family-Shared** member seat rather than your primary personal Google account.

1. From the repository root, ensure extension icons are present (pre-generated or rebuilt deterministically with zero external dependencies):
   ```bash
   npm run icons:generate
   ```
2. In Chrome, open `chrome://extensions`, toggle **Developer mode** ON, click **Load unpacked**, and select `packages/extension`.
3. Navigate to `https://flow.google.com/` and sign in normally.
4. Click the **FlowBeam** toolbar icon:
   - Enter your **Relay URL** (`https://flowbeam-relay.<your-subdomain>.workers.dev`) and `ADMIN_PAIRING_SECRET`.
   - Choose your **Autonomy Mode** (`Checkpoint` default requires local popup approval per spend; `Full-Auto` executes within your caps) and **Daily Credit Ceiling**.
   - Click **Mint 4h Agent Token** to generate and copy a short-lived, budget-capped session token (`fbm_sess_<48-hex>`).

### Step 3: Connect Any MCP Client (Desktop & Remote Cloud VMs)

#### Option A: Desktop Plugin, MCP HTTP, or Local Stdio

- **Native Plugin Bundle (`plugin.json` + `hooks.json` + `skills/`):**
  ```bash
  agy plugin install Vicuko/flowbeam
  ```
- **Direct MCP Streamable HTTP (`2025-03-26`, zero local process required):**
  Point any Streamable HTTP MCP client at:
  - **URL:** `https://flowbeam-relay.<your-subdomain>.workers.dev/mcp`
  - **Header:** `Authorization: Bearer fbm_sess_<48-hex>`
- **Local MCP Stdio Server (Node `>=22`, zero external npm dependencies):**
  ```json
  {
    "mcpServers": {
      "flowbeam": {
        "command": "npx",
        "args": ["-y", "flowbeam", "mcp"],
        "env": {
          "FLOWBEAM_RELAY_URL": "https://flowbeam-relay.<your-subdomain>.workers.dev",
          "FLOWBEAM_RELAY_TOKEN": "fbm_sess_<48-hex>"
        }
      }
    }
  }
  ```

#### Option B: Remote Cloud VMs & Headless Agent Sandboxes

1. Run the interactive initializer inside the remote workspace to view setup instructions and optionally copy `.env.example` (never writes raw secrets to disk):
   ```bash
   npx flowbeam init
   ```
2. Inject `FLOWBEAM_RELAY_URL` and `FLOWBEAM_RELAY_TOKEN` via your cloud environment's encrypted secret manager or `<credential-card>` secret prompt so bearer tokens are proxy-injected or exported securely in memory — **never paste live tokens into chat transcripts or commit `.env` files**.
3. Confirm live connectivity from the remote VM:
   ```bash
   npx flowbeam status --one-line
   ```

---

## Live Account & Credit Telemetry

Agents make poor media-generation decisions when flying blind on remaining monthly credits or active rate limits. FlowBeam keeps every agent turn synchronized with your real Google Flow balance at **0 credits**:

1. **`PreInvocation` Hook Banner (`hooks.json` -> `scripts/pre-invocation-status.mjs`):**
   Runs in `<20 ms` against your Relay's cached snapshot (with a hard `1500 ms` fail-open timeout) and injects a single status line before each turn:
   ```text
   FlowBeam [FLOW-01 · ULTRA]: 12450 cr left | Session: 20/200 cr | Burst 10m: 1/5 | Tab: connected
   ```
2. **Read-Only MCP Resource (`flow://account/status`):**
   Exposes PII-masked account telemetry (`accountAlias`, `planTier`, `autonomyMode`, `flowCredits.remaining`, `flowCredits.monthlyAllowance`, `flowCredits.lastJobDelta`, `sessionBudget`, `dailyBudget`, `modelsLive` live per-model credit costs, and `health`).
3. **Zero-Credit Pre-Spend DOM Verification (`flow_quote`):**
   Toggles Flow's Manual Mode (`Flow Agent` OFF), configures the target model (`Veo 3.1`, `Omni 1.2`, `Nano Banana`), and reads Flow's live UI cost banner (`"Generating will use <N> credits"`) **without** clicking Generate.
4. **Piggybacked `_telemetry` on Every Tool Call:**
   Every `tools/call` payload returned by `POST /mcp` and `npx flowbeam mcp` attaches the freshest `_telemetry` JSON object, so agents see exact post-job credit deltas immediately without polling.

---

## MCP Tools, CLI & Environment Reference

### MCP Tools (`POST /mcp` & `npx flowbeam mcp`)

| Tool | Credits | Required Arguments | Optional Arguments & Behavior |
| :--- | :---: | :--- | :--- |
| `flow_status` | `0` | *(none)* | Returns live sanitized account, credit, budget, model cost, and tab health snapshot. |
| `flow_quote` | `0` | `mediaType` (`image` \| `video`), `prompt` (`<=4000` chars), `maxCredits` (`0..500`) | `model`, `aspectRatio` (`9:16` \| `16:9` \| `1:1` \| `4:5`), `durationSec` (`3..15`), `startFrameAssetId`, `referenceAssetIds` (`1..3` project asset IDs). Attaches canvas frames/ingredients and verifies live DOM credit cost without generating. |
| `flow_generate` | Model cost | `mediaType` (`image` \| `video`), `prompt` (`<=4000` chars), `maxCredits` (`0..500`) | `model` (defaults: `Nano Banana 2.1` for image, `Veo 3.1 - Lite` for video), `aspectRatio`, `durationSec`, `startFrameAssetId`, `referenceAssetIds` (`1..3` project asset IDs). Fails closed (`START_FRAME_NOT_FOUND` / `REFERENCE_ASSET_NOT_FOUND`) if an anchor asset is missing, and enforces session/daily caps + `15–35s` CSPRNG jitter. |
| `flow_list_assets` | `0` | *(none)* | `limit` (`1..100`, default `20`). Sweeps the virtualized project grid and lists generated assets in the pinned Flow project. |
| `flow_download_asset` | `0` *(default)* | `assetId` (`/^[A-Za-z0-9_-]{3,80}$/`) | `exportTier`: **`1080p_upscaled` (`0` credits, default)**, `720p_original` (`0` cr), `270p_gif` (`0` cr), or `4k_upscaled_paid` (`50` cr — blocked unless `allowPaid4k: true`). |

### CLI Commands (`npx flowbeam <command>`)

```bash
# Print full or 1-line live credit & tab status
flowbeam status [--json | --one-line]

# Verify exact live credit cost in Flow UI without spending credits
flowbeam quote --type video --prompt "Macro espresso crema swirl, warm studio lighting" --max-credits 20 --model "Veo 3.1 - Lite"

# Generate 0-credit static character/set anchor images, then compose a shot keyframe with --ref
flowbeam generate --type image --prompt "35mm tungsten studio portrait of lead barista in denim apron" --max-credits 0 --model "Nano Banana 2.1" --aspect 9:16
flowbeam generate --type image --prompt "Medium shot of barista pouring latte art at marble counter" --max-credits 0 --ref fbm_image_a1b2c3d4 --ref fbm_image_e5f6a7b8 --aspect 9:16

# Animate an approved static keyframe into video with fail-closed startFrameAssetId attachment
flowbeam generate --type video --prompt "Slow push-in as steam rises from the cup, subtle natural hand motion" --max-credits 20 --model "Veo 3.1 - Lite" --start-frame fbm_image_99887766 --aspect 9:16

# List recent assets in the pinned Flow project tab
flowbeam assets --limit 20

# Stream an asset to disk with SHA-256 integrity verification (defaults to 0-credit 1080p_upscaled)
flowbeam download <assetId> --out ./clip.mp4 --tier 1080p_upscaled

# Start the JSON-RPC 2.0 MCP server over stdio
flowbeam mcp

# Display 3-step setup guide and optionally copy .env.example
flowbeam init
```

---

## Recommended Static-First Multi-Shot Pipeline (`0-Credit` Anchors -> `Veo 3.1`)

Text-only multi-clip video generation suffers from character drift, lighting shifts, and wasted retry credits. FlowBeam `v0.1.12`–`v0.1.13` enables a deterministic **Static Images First -> Video** pipeline inside a single pinned `/project/*` workspace:

1. **Style Bible (Prompt Prefix):** Lock lens focal length, color temperature, film stock/lighting palette, and camera movement vocabulary once per project.
2. **Character & Set Static Anchors (`Nano Banana 2.1`, `0` Credits):** Generate standalone reference stills of recurring characters, props, and environments at `maxCredits: 0`. Record their `assetId` values from `flow_generate` / `flow_list_assets`.
3. **Per-Shot Static Keyframes (`0` Credits + `referenceAssetIds`):** Generate each shot's opening frame via `flow_generate` (`mediaType: "image"`, `maxCredits: 0`) passing `referenceAssetIds` (`--ref <id>`, `1..3` ingredients) so every shot shares identical character faces, wardrobe, and set geometry before spending a single video credit.
4. **Anchored Image-to-Video (`Veo 3.1` + `startFrameAssetId` / `referenceAssetIds`):** Animate approved keyframes via `flow_generate` (`mediaType: "video"`) with `startFrameAssetId` (`--start-frame <id>`) and optional `referenceAssetIds` (`<= 3`). FlowBeam locates each tile across Flow's virtualized scroll grid, attaches it into the `/animate` or `/video` composer, verifies the composer attachment chip/thumbnail, and fails closed (`START_FRAME_NOT_FOUND` / `REFERENCE_ASSET_NOT_FOUND` / `ASSET_ATTACHMENT_FAILED`) rather than risking unanchored credit spend.

---

## Background Tab Autonomy & Human Boundaries (`v0.1.12`–`v0.1.13`)

| Capability / Boundary | Execution Mode | Behavior |
| :--- | :---: | :--- |
| **Sticky `/project/*` Tab Pinning (`pinnedFlowTabId`)** | **100% Autonomous** | Pins the active Flow `/project/*` tab in `chrome.storage.session`, ignores unpinned Flow tabs so multi-tab browsing cannot hijack jobs, and offers a 1-click **Pin Active Tab** switcher in the popup. |
| **Offline Background Tab Auto-Launch** | **100% Autonomous** | When zero Flow tabs are open in an awake Chrome window, non-status intents call `chrome.tabs.create({ active: false })` to reopen `pinnedFlowProjectUrl` (or Flow home) without stealing window focus. |
| **Unfocused ProseMirror `/image`, `/video`, `/animate` & Asset Attachment** | **100% Autonomous** | Dispatches `MAIN`-world ProseMirror transactions, virtualized grid sweeps, start-frame/ingredient attachment verification, and service-worker unthrottled timers in background tabs. |
| **`1080p_upscaled` Export & SHA-256 Streaming** | **100% Autonomous** | Follows allowlisted Google media CDN redirects (`<= 50 MB`) and verifies end-to-end SHA-256 digests at `0` extra Flow credits. |
| **Initial Google Sign-In & Session Re-Auth (`login_required`)** | **Human-Only Boundary** | FlowBeam never touches authentication origins, passwords, 2FA, or cookies; sign in manually once in your local Chrome profile. |
| **Anti-Bot / CAPTCHA Verification (`captcha_paused`)** | **Human-Only Boundary** | Immediately halts queued spend when a visible challenge appears; never attempts automated solving or bypass. |
| **Checkpoint Spend Approvals & Circuit Breaker Reset** | **Human-Controlled** | In `Checkpoint` mode (or after `2` consecutive `403` strikes -> `circuit_open`), human confirmation in the local popup is required before spending credits. |
| **Scene Extension (`extendAssetId` / Flow Scene Builder)** | **Manual UI Boundary** | Multi-clip timeline extension inside Flow's Scene Builder remains manual in `v0.1.13`; chain shots deterministically using per-shot `0`-credit keyframes + `startFrameAssetId`. |

### Environment Variables & Relay Endpoints

| Variable | Scope | Purpose |
| :--- | :--- | :--- |
| `ADMIN_PAIRING_SECRET` | Cloudflare Worker Secret & Chrome Extension Popup | Authenticates outbound Extension WebSocket (`GET /v1/ws`), session token minting (`POST /v1/sessions`), and asset uploads (`PUT /v1/assets/:assetId`). Never shared with remote VMs. |
| `ALLOWED_EXTENSION_IDS` | Optional Cloudflare Worker Var | Comma-separated 32-char Chrome extension IDs (`[a-p]{32}`) pinned for CSWSH `Origin` checks on `GET /v1/ws` and CORS. |
| `FLOWBEAM_RELAY_URL` | CLI / MCP Client / Remote VM | Base HTTPS URL of your private Cloudflare Worker Relay (e.g. `https://flowbeam-relay.<subdomain>.workers.dev`). |
| `FLOWBEAM_RELAY_TOKEN` | CLI / MCP Client / Remote VM | Short-lived, budget-capped session token (`fbm_sess_<48-hex>`) authenticating `GET /v1/status`, `POST /v1/intents`, `GET /v1/assets/:assetId`, and `POST /mcp`. |
| `FLOWBEAM_ACCOUNT_ALIAS` | Optional Client / Extension Label | Opaque non-PII account alias (e.g. `FLOW-01`) shown in status banners. |
| `FLOWBEAM_DOWNLOAD_DIR` | Optional MCP Server Env Var | Extra sandbox root directory allowed for `flow_download_asset` writes alongside `cwd` and `os.tmpdir()`. |

---

## 5-Layer Zero-Trust Security Model

1. **Browser-Locked Credentials, Origin Scope & Sender Isolation:** `manifest.json` requests only `https://flow.google.com/*` (`storage`, `alarms`, `tabs`, `scripting`) with zero `cookies`, `debugger`, `history`, or `<all_urls>` permissions. `service-worker.js` and `content-script.js` enforce intra-extension sender isolation (`popup/` vs `flow_content`), and media exports pass a strict Google host SSRF allowlist (`isAllowedFlowMediaUrl`), post-redirect URL check, and `50 MB` cap.
2. **Typed Intent Allowlist, Batch Caps & Output Sandbox:** `validateAgentIntent()` accepts only the 5 typed actions above with mandatory integer `maxCredits` and rejects `script`, `eval`, `code`, `selector`, `xpath`, `cookies`, or `url`. Relay and stdio enforce `MAX_JSONRPC_BATCH = 20`, `128 KB` stdio line limits, atomic SQLite `transactionSync` reservation (`MAX_CONCURRENT_JOBS = 8`), and MCP `flow_download_asset` path/symlink/dot-segment/extension confinement (`UNSAFE_OUTPUT_PATH`).
3. **HMAC-SHA256 Tickets, CSWSH Guard, Rate Limits & Headers:** `fbm_sess_<48-hex>` tokens (`4h` default, `24h` max) are stored only as SHA-256 digests and verified in constant time. `/v1/ws` adds replay-guarded `flowbeam-hmac.<ts>.<nonce>.<sig>` tickets (`ws_nonces` table), CSWSH `Origin` validation + optional `ALLOWED_EXTENSION_IDS` pinning, HTTP `429` brute-force rate limiting (`auth_failures` table), and hardened headers (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `Referrer-Policy`, `X-Content-Type-Options`).
4. **TLS Enforcement, End-to-End Integrity & Circuit Breakers:** Clients enforce HTTPS for non-loopback Relay URLs (`INSECURE_RELAY_URL`) and verify SHA-256 digests across `PUT /v1/assets/:assetId` (HTTP `422` on mismatch) and downloads (`INTEGRITY_MISMATCH`). `Checkpoint` mode, CSPRNG jitter (`15–35s`), `5` jobs / `10m` burst caps, and the 2-strike `403` / CAPTCHA circuit breaker protect your Flow account.
5. **PII-Stripped Telemetry & Scalable Repo Gate:** `sanitizeAccountTelemetry()` masks email-like strings into opaque aliases before leaving Chrome, and `npm run security:check` (`scripts/security-check.mjs`, `32 MB` `git log` buffer scaling past `1,000+` commits) enforces zero leaked keys, zero PII/workstation paths, and zero exfiltration APIs on every commit and CI run.

See [`SECURITY.md`](./SECURITY.md) for the full threat model and vulnerability disclosure policy.

---

## Disclaimer (Unofficial Project & Google Flow Terms of Service)

FlowBeam is an independent, unofficial open-source software project licensed under the [MIT License](./LICENSE). It is **not** affiliated with, endorsed by, sponsored by, or supported by Google LLC.

Users are solely responsible for reviewing and complying with Google Flow's Terms of Service, acceptable-use policies, and content guidelines. FlowBeam is designed as a personal accessibility and remote-workspace bridge for your own authorized browser session: never use it to resell shared access, circumvent rate limits, or bypass CAPTCHAs or authentication challenges.
