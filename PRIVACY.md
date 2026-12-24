# Privacy Policy for FlowBeam — Remote MCP Bridge for Google Flow

**Last Updated:** 2026-12-24

FlowBeam ("the Extension") is an open-source Chrome Manifest V3 extension that bridges an active `https://flow.google.com/*` tab to a self-hosted relay controlled entirely by the user. We operate zero analytics servers, zero telemetry collectors, and zero shared proxy endpoints.

## 1. Zero Developer or Third-Party Data Collection

The developers of FlowBeam do **not** collect, receive, store, rent, or sell any personal data, browsing history, credentials, prompts, or generated media. The Extension contains no analytics SDKs, no crash-reporting trackers, no advertising identifiers, and no calls to developer-operated servers.

## 2. What Never Leaves Your Browser

FlowBeam is engineered around strict credential isolation:

- **Zero Cookies or Session Tokens:** The Extension does not request cookie permissions and never reads browser cookies, Google authentication headers, OAuth refresh tokens, or hardware-bound session keys.
- **Zero Auth-Origin Access:** The Extension never accesses Google sign-in pages or password forms. You sign in to Google Flow directly in your own browser tab.
- **Zero Raw Email Addresses:** Any account indicator visible in the Google Flow header is scrubbed locally inside Chrome into an opaque alias (such as `ACCT-USR`) before status snapshots are displayed or sent to your relay.
- **Zero Unrelated Browsing Access:** Content script injection is restricted exclusively to `https://flow.google.com/*`. Additional host permissions (`https://storage.googleapis.com/*`, `https://*.googleusercontent.com/*`, and `https://*.googlevideo.com/*`) are used strictly by the background worker to follow `https://flow.google.com/asb/*` media export redirects when you explicitly download a generated video or image. The Extension cannot read or interact with any other website.

## 3. Data Stored Locally on Your Device

FlowBeam uses Chrome's built-in local extension storage (`chrome.storage.local` and `chrome.storage.session` — never `chrome.storage.sync`) to persist operational settings on your machine:

- **Relay Configuration (`chrome.storage.local`):** Your self-hosted `FLOWBEAM_RELAY_URL`, your `ADMIN_PAIRING_SECRET`, your chosen Autonomy Mode (`Checkpoint` or `Full-Auto`), your preferred token duration preset, and your daily credit ceiling.
- **Safety & Credit Ledgers (`chrome.storage.local`):** Your UTC daily Flow credit counter, rolling 10-minute generation timestamps (capped at 5 generations per 10 minutes), consecutive HTTP 403 strike count, and the most recent PII-masked Flow credit balance snapshot (separating dedicated Google Flow credits from Google One AI Credits).
- **Ephemeral Session State (`chrome.storage.session`):** Pending Checkpoint approval cards, WebSocket connection status, and masked metadata (session ID, token preview suffix, credit cap, and expiration time) for active minted session tokens. Ephemeral session storage is cleared automatically every time Chrome closes.

## 4. Data Transmitted to Your Self-Hosted Relay

Until you explicitly enter and save your own `FLOWBEAM_RELAY_URL` and `ADMIN_PAIRING_SECRET` in the FlowBeam popup, the Extension makes **zero** external network requests.

Once configured by you, the Extension opens an outbound encrypted `wss://` connection solely to your specified `FLOWBEAM_RELAY_URL` — authenticating via replay-guarded `HMAC-SHA256` handshake tickets (`flowbeam-secret.*` / `flowbeam-hmac.*`) derived from `ADMIN_PAIRING_SECRET` rather than transmitting the raw secret in cleartext URLs — to exchange:

1. **PII-Masked Credit Telemetry:** Opaque account alias, plan tier (`FREE`, `PRO`, `ULTRA`), remaining dedicated Google Flow credits (and separated Google One AI Credits if displayed), active model credit costs, daily/session budget counters, and tab health status (`connected`, `offline`, `login_required`, `captcha_paused`, `circuit_open`).
2. **Typed Command Results:** Credit quotes and generation completion metadata requested by an agent holding a valid, revocable `FLOWBEAM_RELAY_TOKEN` that you minted.
3. **Requested Media Exports:** Binary image or video files fetched strictly from same-origin `blob:` URLs or allowlisted Google Flow media hosts (`flow.google.com`, `storage.googleapis.com`, `*.googleusercontent.com`, `*.googlevideo.com`, `*.ggpht.com`, `*.gstatic.com`) with post-redirect validation, `SHA-256` digest verification, and a `50 MB` cap, uploaded via `PUT /v1/assets/:assetId` to your self-hosted relay only when explicitly requested by an authorized `flow_download_asset` action.

## 5. Third-Party Services

FlowBeam does not integrate with any third-party analytics, advertising, or cloud proxy services. When you deploy your own private relay (for example on Cloudflare Workers), data processed by that Worker is governed by your own Cloudflare account configuration and retention settings.

## 6. Data Retention and User Deletion Controls

- **Local Extension Data:** Remains exclusively on your computer until you change it or uninstall the Extension. Uninstalling FlowBeam from `chrome://extensions` immediately and permanently deletes all `chrome.storage.local` and `chrome.storage.session` records.
- **Scoped Session Tokens:** Expire automatically after their configured duration (`1h`, `4h` default, `12h`, custom hours, or `Undefined` up to 365 days) and can be revoked individually or all at once at any time from the Active Tokens list in the popup. Rotating `ADMIN_PAIRING_SECRET` on your self-hosted relay immediately revokes extension pairing.
- **Ephemeral Relay Media:** Exported media blobs staged on a self-hosted FlowBeam Relay are purged automatically on relay expiration alarms.

## 7. Changes to This Policy

Any updates to this Privacy Policy will be committed to `PRIVACY.md` in the public repository with an updated revision date prior to publishing a new Chrome Web Store version.

## 8. Contact

For privacy questions or security reports, open an issue at https://github.com/Vicuko/flowbeam/issues or contact `vicuko@users.noreply.github.com`.
