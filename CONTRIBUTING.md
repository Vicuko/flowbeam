# Contributing to FlowBeam

Thank you for helping improve FlowBeam! FlowBeam is built to stay small, auditable, dependency-free at its core, and uncompromising on browser credential isolation.

---

## Prerequisites

- **Node.js `>= 22.0.0`** (uses native `node:test`, `node:crypto` Web Crypto, `fetch`, and `node:stream/promises` — zero root npm dependencies).
- **Google Chrome / Chromium** (Manifest V3 support) for local extension testing.
- **Cloudflare Wrangler** *(optional, located in `packages/relay`)* for deploying or running `packages/relay` locally.

---

## Repository Structure

```text
.
├── bin/flowbeam.mjs               # Zero-dependency CLI entrypoint
├── src/
│   ├── protocol.mjs               # Shared wire protocol, intent validator & Web Crypto helpers
│   ├── client.mjs                 # FlowBeamClient HTTP/streaming client + 1-line status formatter
│   └── mcp-stdio.mjs              # JSON-RPC 2.0 MCP stdio server (spec 2025-03-26)
├── packages/
│   ├── relay/                     # Cloudflare Worker + SQLite Durable Object (TypeScript)
│   └── extension/                 # Chrome Manifest V3 extension (https://flow.google.com/* only)
├── scripts/
│   ├── security-check.mjs         # Mandatory secret, PII, MV3 CSP & git history audit gate
│   ├── generate-icons.mjs         # Deterministic pure-Node RGBA PNG generator (16/48/128px)
│   ├── pack-extension.mjs         # Chrome Web Store bundle validator & packager
│   └── pre-invocation-status.mjs  # <1500ms fail-open PreInvocation credit banner hook
├── rules/ & skills/               # Native agent operating rules & credit-budgeting skill
├── tests/                         # Node 22 built-in test suites (node:test)
└── .githooks/pre-commit           # Automated pre-commit execution of security-check.mjs
```

---

## Development Workflow

### 1. Enable the Pre-Commit Security Hook

Configure Git to run `.githooks/pre-commit` automatically before every commit:

```bash
npm run prepare
```

### 2. Generate & Pack Chrome Extension Assets

Regenerate the deterministic `16x16`, `48x48`, and `128x128` PNG icons and validate the Manifest V3 bundle:

```bash
npm run icons:generate
npm run extension:pack
```

### 3. Run the Deterministic Security Gate

Audit every tracked and untracked workspace file plus Git commit history:

```bash
npm run security:check
```

Expected output:

```text
[SECURITY OK] Audited <N> files + git history: 0 leaked keys, 0 credential surfaces, 0 LLM attributions.
```

### 4. Run the Full Test Suite

`npm test` runs `npm run security:check` followed by all `node:test` suites under `tests/`:

```bash
npm test
```

### 5. Typecheck the Cloudflare Worker Relay

```bash
cd packages/relay
npm install
npx tsc --noEmit
```

---

## Mandatory Security, Privacy & Hygiene Rules

`.githooks/pre-commit` and `.github/workflows/ci.yml` enforce strict zero-trust invariants via `scripts/security-check.mjs`. Pull requests will fail CI if any of the following rules are violated:

1. **Zero Real Secrets or Live Tokens:**
   - Never commit `.env` or `.dev.vars` files (only `.env.example` and `packages/relay/.dev.vars.example` are permitted).
   - In documentation, always use clearly truncated placeholders such as `fbm_sess_<48-hex>`. In unit tests, construct synthetic negative-test strings dynamically at runtime so static file scans stay clean.
2. **Zero Personal Emails or Local Workstation Paths:**
   - Configure Git with your GitHub privacy email (`<id>+<handle>@users.noreply.github.com`) before committing:
     ```bash
     git config user.email "your-id+your-handle@users.noreply.github.com"
     ```
   - Use `@example.com` (e.g. `creator@example.com`) if an illustrative email string is ever needed in documentation.
   - Never include absolute local workstation user-directory paths in code, tests, or markdown; always use repository-relative paths.
3. **Zero Credential-Exfiltration or Unsafe Execution Surfaces:**
   - Never add `cookies`, `debugger`, `history`, `bookmarks`, `topSites`, `webRequestBlocking`, `management`, or `<all_urls>` to `packages/extension/manifest.json`.
   - Never use `document.cookie`, `chrome.cookies`, `chrome.debugger`, `eval()`, `new Function()`, `--remote-debugging-port`, inline `<script>` tags, or inline `on*=` HTML event handlers.
   - Never use `Math.random()` for tokens or jitter, and never compare secrets with raw `===` (always use `generateSecureToken`, `computeHumanJitterMs`, and `verifySecretConstantTime` from `src/protocol.mjs`).
4. **Clean Human Commit Provenance:**
   - Keep source headers, documentation, and commit messages free of automated model authorship trailers or disclaimers.

---

## Pull Request Checklist

- [ ] `npm run security:check` passes with `[SECURITY OK]`.
- [ ] `npm test` passes with 0 failures on Node.js `>= 22` (including `tests/attack-vectors.test.mjs`).
- [ ] `npm run extension:pack` passes with `[PACK OK]`.
- [ ] `npx tsc --noEmit` passes inside `packages/relay`.
- [ ] Any protocol or CLI flag additions update `src/protocol.mjs`, unit tests in `tests/`, `README.md`, and `docs/ARCHITECTURE.md` together.
