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
- **Assumed Compromise Scenario:** Even if a remote sandbox is prompt-injected or its `fbm_sess_<48-hex>` token leaks:
  - The attacker **cannot** read Google cookies, OAuth tokens, DBSC keys, `localStorage`, or user email addresses.
  - The attacker **cannot** execute arbitrary JavaScript, CSS/XPath selectors, or navigate Chrome away from `https://flow.google.com/*`.
  - The attacker **cannot** mint new session tokens (requires `ADMIN_PAIRING_SECRET`) or spend beyond the token's remaining `maxSessionCredits` and the extension's local UTC daily credit ceiling.
  - When the Chrome extension is in **`Checkpoint`** mode (the default), every credit-spending request pauses in the local browser popup awaiting human approval.

### 2. Self-Hosted Cloudflare Worker + SQLite Durable Object (`Single-Tenant Relay`)
- Deployed to the user's own Cloudflare account (`packages/relay`), eliminating shared third-party SaaS brokers.
- Stores **only** lowercase hex SHA-256 digests (`sha256Hex`) of minted `fbm_sess_<48-hex>` tokens in Durable Object SQLite (`sessions` table) — raw session tokens are returned once at mint time and never persisted.
- Authenticates `ADMIN_PAIRING_SECRET` and session digests using constant-time SHA-256 digest comparisons (`verifySecretConstantTime` via `crypto.subtle.timingSafeEqual`) to prevent length and timing side-channels.
- Ephemeral media blobs uploaded to `PUT /v1/assets/:assetId` are isolated per Durable Object instance, streamed without unbounded text buffering, and purged automatically on expiration via Durable Object `alarm()`.

### 3. Local Chrome MV3 Extension (`High-Trust Browser Boundary`)
- Scoped strictly to `"host_permissions": ["https://flow.google.com/*"]`.
- Initiates an **outbound-only** TLS 1.3 WebSocket (`wss://`) to `/v1/ws` on the user's Relay; opens **zero** inbound ports and never requires `--remote-debugging-port`.
- Enforces strict Manifest V3 Content Security Policy (zero inline `<script>` tags, zero inline `on*=` event handlers, zero `eval()` or `new Function()`).

---

## Credential & Data Isolation Guarantees

| Data / Capability | Crosses Relay Boundary? | Enforcement Mechanism |
| :--- | :---: | :--- |
| **Google Cookies (`SID`, `HSID`, `__Secure-*`)** | **NEVER** | `cookies` permission omitted from `manifest.json`; `document.cookie` & `chrome.cookies` blocked by `npm run security:check`. |
| **DBSC Hardware-Bound Session Keys** | **NEVER** | Managed natively inside Chrome's network stack on the local workstation. |
| **`accounts.google.com` Auth Origin** | **NEVER** | `host_permissions` restricted exclusively to `https://flow.google.com/*`; `accounts.google.com` references blocked in code. |
| **`localStorage` / `IndexedDB` / Browsing History** | **NEVER** | Extension reads only Flow UI status/asset DOM nodes; `history`, `bookmarks`, `topSites`, and `<all_urls>` are prohibited. |
| **Raw Google Account Email Address** | **NEVER** | `sanitizeAccountTelemetry()` strips any email-like string (e.g. `creator@example.com` -> `ACCT-CRE`) before leaving Chrome. |
| **Arbitrary JS / Selectors (`eval`, `xpath`, `url`)** | **NEVER** | `validateAgentIntent()` rejects `script`, `eval`, `code`, `selector`, `xpath`, `cookies`, and `url` keys at both client and Relay. |
| **Typed Generation & Asset Intents** | **Yes** *(Validated JSON)* | Allowlisted to `flow_status`, `flow_quote`, `flow_generate`, `flow_list_assets`, and `flow_download_asset` with mandatory integer `maxCredits`. |
| **PII-Masked Credit & Health Telemetry** | **Yes** *(Sanitized JSON)* | Opaque `accountAlias`, `planTier` (`FREE` \| `PRO` \| `ULTRA`), integer credit counts, per-model costs, and burst/strike counters. |
| **Requested Output Media Streams** | **Yes** *(On explicit request)* | Alphanumeric `assetId` (`/^[A-Za-z0-9_-]{3,80}$/`), streamed via `PUT / GET /v1/assets/:assetId` with end-to-end SHA-256 verification. |

---

## Account Safety & Operational Best Practices

1. **Use an Isolated Chrome Profile:** Sign into `https://flow.google.com/` inside a dedicated Chrome profile backed by a secondary or **Google One Family-Shared** member account rather than your primary personal email account.
2. **Keep `Checkpoint` Mode Enabled When Interactive:** Use `Checkpoint` mode by default and mint narrow `fbm_sess_<48-hex>` tokens (`maxSessionCredits` + `4h` TTL) whenever delegating to remote sandboxes.
3. **Never Bypass CAPTCHAs or `403` Circuit Breakers:** FlowBeam enforces `15–35s` Web Crypto CSPRNG human jitter, a `5` jobs / `10m` burst cap, and a 2-strike HTTP `403` / CAPTCHA circuit breaker (`captcha_paused` / `circuit_open`). If paused, resolve any prompt manually inside your local Chrome window.
4. **Rotate Secrets Immediately if Compromised:** Run `wrangler secret put ADMIN_PAIRING_SECRET` on your Cloudflare Worker to invalidate extension pairing, or wait/purge Durable Object sessions to revoke active `fbm_sess_<48-hex>` tokens.

---

## Mandatory Automated Security Gate (`npm run security:check`)

Every pre-commit hook (`.githooks/pre-commit`) and GitHub Actions CI run executes `node ./scripts/security-check.mjs` across the entire working tree and Git history. A single finding fails the build (`exit 1`):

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
