# Security Policy & Zero-Trust Threat Model

FlowBeam is engineered around a core invariant: **authenticating a remote cloud VM or MCP agent to use your Google Flow media-generation session must never expose your Google account credentials, cookies, hardware-bound keys, or personal identity.**

---

## Supported Versions

| Version | Security Updates |
| :--- | :---: |
| `0.1.x` | Supported |
| `< 0.1.0` | Unsupported |

---

## Threat Model & Trust Boundaries

FlowBeam partitions execution across three explicit trust zones:

### 1. Remote Agent / Cloud VM (`Untrusted / Semi-Trusted`)
- Holds only `FLOWBEAM_RELAY_URL` and `FLOWBEAM_RELAY_TOKEN` (a short-lived, budget-capped `fbm_sess_<48-hex>` bearer token; default TTL `4h`, hard cap `24h`) authorizing `GET /v1/status`, `POST /v1/intents`, `GET /v1/assets/:assetId`, and `POST /mcp`.
- Enforces **non-loopback HTTPS** on `FLOWBEAM_RELAY_URL` (`isAllowedRelayOriginUrl`; permits `http:` only on `127.0.0.1`, `localhost`, `[::1]`, or `::1`, rejecting remote cleartext URLs with `INSECURE_RELAY_URL`).
- Enforces **end-to-end SHA-256 stream verification** on downloads (`FlowBeamClient.downloadAsset()`); any mismatch against `x-flowbeam-sha256` or intent metadata unlinks the temporary file and throws `INTEGRITY_MISMATCH`.
- Confines MCP `flow_download_asset` output paths via `resolveSafeMcpOutputPath` (blocking `..` traversal, dot-segments such as `.git`/`.githooks`/`.ssh`/`.env`, symlink escapes, and non-media/executable extensions outside canonical `os.tmpdir()`, `cwd`, or `FLOWBEAM_DOWNLOAD_DIR` with `UNSAFE_OUTPUT_PATH`), and limits stdio JSON-RPC to `128 KB` (`131_072` bytes) per line and `<= 20` items per batch (`-32600`).
- **Assumed Compromise Scenario:** Even if a remote sandbox is prompt-injected or its `fbm_sess_<48-hex>` token leaks:
  - The attacker **cannot** read Google cookies, OAuth tokens, DBSC keys, `localStorage`, or user email addresses.
  - The attacker **cannot** execute arbitrary JavaScript, CSS/XPath selectors, or navigate Chrome away from `https://flow.google.com/*`.
  - The attacker **cannot** mint new session tokens (`POST /v1/sessions` requires `ADMIN_PAIRING_SECRET`) or spend beyond the token's remaining `maxSessionCredits`, concurrent job cap (`MAX_CONCURRENT_JOBS = 8`), and the extension's local UTC daily credit ceiling.
  - When the Chrome extension is in **`Checkpoint`** mode (the default), every credit-spending request pauses in the local browser popup awaiting human approval.

### 2. Self-Hosted Cloudflare Worker + SQLite Durable Object (`Single-Tenant Relay`)
- Deployed to the user's own Cloudflare account (`packages/relay`), eliminating shared third-party SaaS brokers.
- Stores **only** lowercase hex SHA-256 digests (`sha256Hex`) of minted `fbm_sess_<48-hex>` tokens in Durable Object SQLite (`sessions` table) — raw session tokens are returned once at mint time and never persisted.
- Authenticates `ADMIN_PAIRING_SECRET` and session digests using constant-time SHA-256 digest comparisons (`verifySecretConstantTime` via `crypto.subtle.timingSafeEqual`) to prevent length and timing side-channels.
- Protects `GET /v1/ws` with **HMAC-SHA256 replay-guarded handshake tickets** (`flowbeam-hmac.<ts>.<nonce>.<sig>` over `flowbeam-ws-v1:<ts>:<nonce>`, `±300s` clock window, `16–64` hex nonce persisted in SQLite `ws_nonces` and purged by `alarm()`; legacy `flowbeam-secret.` fallback retained for compatibility) plus **CSWSH `Origin` validation** (`isAllowedExtensionOrigin`, requiring `chrome-extension://[a-p]{32}` and rejecting mismatched origins with HTTP `403`) and optional **`ALLOWED_EXTENSION_IDS`** comma-separated ID pinning.
- Enforces **HTTP `429` (`Retry-After: 60`) brute-force rate limiting** across `/v1/sessions`, `/v1/ws`, `/v1/status`, `/v1/intents`, `/v1/assets/`, and `/mcp` via SQLite `auth_failures` (`>= 10` failed attempts per minute bucket; rows older than 5 minutes purged by `alarm()`).
- Emits hardened security headers on all Relay responses: `Strict-Transport-Security`, `Content-Security-Policy` (`default-src 'none'; frame-ancestors 'none'`), `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, and `Vary: Origin`.
- Performs **atomic SQLite `transactionSync` reservation** on `POST /v1/intents` (enforcing remaining credit ceiling and `MAX_CONCURRENT_JOBS = 8` in-flight jobs per session) and caps JSON-RPC batch arrays on `POST /mcp` at `MAX_JSONRPC_BATCH = 20` (HTTP `400` / `-32600`).
- Verifies **full-stream SHA-256 digests** on `PUT /v1/assets/:assetId` (rejecting `x-flowbeam-sha256` mismatches with HTTP `422` and deleting uploaded chunks). Ephemeral media blobs (`50 MB` max) are isolated per Durable Object instance, streamed without unbounded text buffering, and purged automatically on expiration via Durable Object `alarm()`.

### 3. Local Chrome MV3 Extension (`High-Trust Browser Boundary`)
- Scoped strictly to `"host_permissions": ["https://flow.google.com/*", "https://storage.googleapis.com/*", "https://*.googleusercontent.com/*", "https://*.googlevideo.com/*"]` (with content scripts injected exclusively into `https://flow.google.com/*`).
- Initiates an **outbound-only** TLS 1.3 WebSocket (`wss://`) to `/v1/ws` using HMAC-SHA256 replay-guarded subprotocol tickets (`mintWsHmacSubprotocol`) and sends `Authorization: Bearer` only on `POST /v1/sessions` and `PUT /v1/assets/:assetId`; opens **zero** inbound ports and never requires `--remote-debugging-port`.
- Enforces **intra-extension sender privilege isolation**: `service-worker.js` exports `isTrustedExtensionSender()` separating `'popup'` (`!sender.tab`, `popup/` URL, matching extension ID) from `'flow_content'` (`https://flow.google.com/` tab, matching extension ID) and rejecting others with `FORBIDDEN_SENDER`; `content-script.js` accepts messages only when `sender.id === chrome.runtime.id && !sender.tab`.
- Enforces a **strict Google media host SSRF allowlist** (`isAllowedFlowMediaUrl`: same-origin `blob:` or HTTPS on `flow.google.com`, `*.googleusercontent.com`, `*.googleapis.com`, `*.googlevideo.com`, `*.ggpht.com`, `*.gstatic.com`, rejecting others with `UNSAFE_MEDIA_ORIGIN`), validates post-redirect `resp.url`, and caps exports at `MAX_EXPORT_BYTES` (`50 MB`, `ASSET_TOO_LARGE`).
- Enforces strict Manifest V3 Content Security Policy (zero inline `<script>` tags, zero inline `on*=` event handlers, zero `eval()` or `new Function()`).

---

## Credential & Data Isolation Guarantees

| Data / Capability | Crosses Relay Boundary? | Enforcement Mechanism |
| :--- | :---: | :--- |
| **Google Cookies (`SID`, `HSID`, `__Secure-*`)** | **NEVER** | `cookies` permission omitted from `manifest.json`; `document.cookie` & `chrome.cookies` blocked by `npm run security:check`. |
| **DBSC Hardware-Bound Session Keys** | **NEVER** | Managed natively inside Chrome's network stack on the local workstation. |
| **`accounts.google.com` Auth Origin** | **NEVER** | `host_permissions` restricted exclusively to `flow.google.com` and cookie-isolated Google media CDNs; `accounts.google.com` references blocked in code. |
| **`localStorage` / `IndexedDB` / Browsing History** | **NEVER** | Extension reads only Flow UI status/asset DOM nodes; `history`, `bookmarks`, `topSites`, and `<all_urls>` are prohibited. |
| **Raw Google Account Email Address** | **NEVER** | `sanitizeAccountTelemetry()` strips any email-like string (e.g. `creator@example.com` -> `ACCT-CRE`) before leaving Chrome. |
| **Arbitrary JS / Selectors (`eval`, `xpath`, `url`)** | **NEVER** | `validateAgentIntent()` rejects `script`, `eval`, `code`, `selector`, `xpath`, `cookies`, and `url` keys at both client and Relay. |
| **Arbitrary Media Origins / Oversized Exports** | **NEVER** | `isAllowedFlowMediaUrl()` + post-redirect check (`UNSAFE_MEDIA_ORIGIN`) and `50 MB` export cap (`ASSET_TOO_LARGE`). |
| **Cross-Origin / Replayed WebSocket Handshakes** | **NEVER** | CSWSH `Origin` validation + optional `ALLOWED_EXTENSION_IDS` (`403`) and HMAC-SHA256 `ws_nonces` replay protection. |
| **Typed Generation & Asset Intents** | **Yes** *(Validated JSON)* | Allowlisted to `flow_status`, `flow_quote`, `flow_generate`, `flow_list_assets`, and `flow_download_asset` with mandatory integer `maxCredits`. |
| **PII-Masked Credit & Health Telemetry** | **Yes** *(Sanitized JSON)* | Opaque `accountAlias`, `planTier` (`FREE` \| `PRO` \| `ULTRA`), integer credit counts, per-model costs, and burst/strike counters. |
| **Requested Output Media Streams** | **Yes** *(On explicit request)* | Alphanumeric `assetId` (`/^[A-Za-z0-9_-]{3,80}$/`), streamed via `PUT / GET /v1/assets/:assetId` with end-to-end SHA-256 verification (`422` / `INTEGRITY_MISMATCH`). |

---

## Account Safety & Operational Best Practices

1. **Use an Isolated Chrome Profile:** Sign into `https://flow.google.com/` inside a dedicated Chrome profile backed by a secondary or **Google One Family-Shared** member account rather than your primary personal email account.
2. **Keep `Checkpoint` Mode Enabled & Pin Extension IDs:** Use `Checkpoint` mode by default, mint narrow `fbm_sess_<48-hex>` tokens (`maxSessionCredits` + `4h` TTL), and set optional `ALLOWED_EXTENSION_IDS` on the Relay to pin your exact 32-character Chrome extension ID.
3. **Never Bypass CAPTCHAs or `403` Circuit Breakers:** FlowBeam enforces `15–35s` Web Crypto CSPRNG human jitter, a `5` jobs / `10m` burst cap, and a 2-strike HTTP `403` / CAPTCHA circuit breaker (`captcha_paused` / `circuit_open`). If paused, resolve any prompt manually inside your local Chrome window.
4. **Rotate Secrets Immediately if Compromised:** Run `wrangler secret put ADMIN_PAIRING_SECRET` on your Cloudflare Worker to invalidate extension pairing, or wait/purge Durable Object sessions to revoke active `fbm_sess_<48-hex>` tokens.

---

## Mandatory Automated Security Gate (`npm run security:check`)

Every pre-commit hook (`.githooks/pre-commit`) and GitHub Actions CI run executes `node ./scripts/security-check.mjs` across the entire working tree and Git history (configured with a `32 MB` `git log` `maxBuffer` so repositories with `1,000+` commits scan cleanly without hitting Node's default `1 MB` `ENOBUFS` limit). A single finding fails the build (`exit 1`):

1. **Secret & Live Token Detection:** Scans all non-binary files and commit messages for Google API keys, GitHub PATs, `sk-*` keys, PEM private keys, OAuth refresh tokens, `.env` / `.dev.vars` files, and live `fbm_adm_*` / `fbm_sess_*` tokens.
2. **Workstation Path & PII Hygiene:** Rejects leaked local home paths and any email address outside `@example.com` and `@users.noreply.github.com`.
3. **Exfiltration Surface Ban:** Rejects `document.cookie`, `chrome.cookies`, `chrome.debugger`, `accounts.google.com`, `eval(`, `new Function(`, and `--remote-debugging-port` across all `.js`, `.mjs`, and `.ts` files.
4. **Manifest V3 Permission & CSP Audit:** Verifies `manifest_version: 3`, blocks sensitive permissions (`cookies`, `debugger`, `history`, `bookmarks`, `topSites`, `webRequestBlocking`, `management`) and broad host patterns (`<all_urls>`, `*://*/*`), validates icon assets exist, and bans inline scripts/handlers in extension HTML.
5. **Cryptographic & Attribution Hygiene:** Audits repository files and Git commit logs to enforce clean human commit provenance without automated model authorship trailers.

Run the gate locally at any time:

```bash
npm run security:check
```

---

## Responsible Vulnerability Disclosure

**Please do NOT report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Report suspected vulnerabilities privately via **GitHub Security Advisories**:

- **Direct URL:** `https://github.com/Vicuko/flowbeam/security/advisories/new`

When submitting a report, please include:
1. Affected component(s) (`packages/extension`, `packages/relay`, `src/protocol.mjs`, `src/client.mjs`, or `src/mcp-stdio.mjs`).
2. Step-by-step reproduction instructions or a minimal proof-of-concept test case.
3. Potential impact across FlowBeam's credential-isolation or credit-budget invariants.

We aim to acknowledge all valid reports within **48 hours** and publish a coordinated fix and advisory within **7 days**.
