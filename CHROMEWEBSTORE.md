# Chrome Web Store Listing — FlowBeam — Remote MCP Bridge for Google Flow

> Last Updated: 2026-12-22

## Store Listing

**Extension Name** [REQUIRED]
FlowBeam — Remote MCP Bridge for Google Flow

**Short Description** [REQUIRED]
Zero-trust remote MCP bridge & live credit telemetry for Google Flow. Zero cookies or auth tokens ever leave Chrome.

**Detailed Description** [REQUIRED]
Connect your active Google Flow session and monthly creative credits to your own remote development workspaces and Model Context Protocol (MCP) tools without ever exporting browser cookies or opening local debugging ports.

Key Features
Live Flow Credit & Model Telemetry: View your remaining Google Flow credits, active plan tier, and per-model generation costs before running a single prompt.
Pre-Spend Credit Verification: Preview exact credit quotes directly from the Google Flow composer before approving or starting a generation.
Human-First Spend Controls: Stay in Checkpoint mode to approve credit-spending requests with one click in the extension popup, or switch to Full-Auto within strict session and daily credit ceilings.
Account Safety Guardrails: Built-in human pacing between generations, a rolling 10-minute burst cap, and an automatic pause whenever Google Flow requests human verification.
Zero-Cost Default Exports: Exports completed videos and images at 1080p Upscaled (0 extra credits) by default while blocking paid 4K exports unless you explicitly opt in.
One-Click Scoped 4-Hour Tokens: Mint short-lived, revocable session tokens capped to a specific credit allowance right from the toolbar popup.

How to Use FlowBeam
1. Deploy your private self-hosted FlowBeam Relay to your own Cloudflare account and set your `ADMIN_PAIRING_SECRET`.
2. Open `https://flow.google.com/` in Chrome, sign in directly in your browser, and open the FlowBeam toolbar popup.
3. Enter your Relay URL (`FLOWBEAM_RELAY_URL`) and `ADMIN_PAIRING_SECRET`, choose your daily credit ceiling, and click Save & Connect Relay.
4. Click Mint 4h Agent Token to copy a short-lived `FLOWBEAM_RELAY_TOKEN` for your remote CLI or MCP client.

Privacy & Credential Isolation
FlowBeam operates strictly on `https://flow.google.com/*` and communicates exclusively with the self-hosted Relay URL you configure. Browser cookies, login credentials, raw email addresses, and browsing activity on other websites are never read, stored, or transmitted.

Support & Feedback
Report issues, review the open-source code, or request features at https://github.com/Vicuko/flowbeam/issues

**Category** [REQUIRED]
Developer Tools

**Single Purpose** [REQUIRED]
Bridges an active Google Flow browser tab to the user's self-hosted Model Context Protocol (MCP) relay with live credit telemetry and human spend limits.

**Primary Language** [REQUIRED]
English

## Graphics & Assets

| Asset | Dimensions | Status | Filename |
|-------|-----------|--------|----------|
| Store Icon [REQUIRED] | 128×128 PNG | ✅ Ready | `packages/extension/icons/icon-128.png` |
| Toolbar Icon (48px) | 48×48 PNG | ✅ Ready | `packages/extension/icons/icon-48.png` |
| Favicon / Badge Icon (16px) | 16×16 PNG | ✅ Ready | `packages/extension/icons/icon-16.png` |
| Screenshot 1 [REQUIRED] | 1280×800 | 🟡 Capture before upload | `store-assets/screenshot-1-popup-telemetry.png` |
| Screenshot 2 [RECOMMENDED] | 1280×800 | 🟡 Capture before upload | `store-assets/screenshot-2-checkpoint-approval.png` |
| Screenshot 3 [RECOMMENDED] | 1280×800 | 🟡 Capture before upload | `store-assets/screenshot-3-mint-4h-token.png` |
| Small Promo Tile [RECOMMENDED] | 440×280 | ⬜ Optional | `store-assets/promo-small-440x280.png` |

### Screenshot Notes
1. **Screenshot 1**: Chrome window on `https://flow.google.com/` with the FlowBeam popup open displaying Live Flow Telemetry (masked account alias, credit balance, UTC daily cap, 10-minute burst meter, and green `Flow Connected` status pill).
2. **Screenshot 2**: Checkpoint approval banner inside the FlowBeam popup showing an incoming video generation request with its pre-verified credit quote and Approve / Reject buttons.
3. **Screenshot 3**: One-click 4-hour scoped session token minting panel (`FLOWBEAM_RELAY_TOKEN`) alongside adaptive dark-mode and light-mode popup views.

## Permissions Justification

| Permission | Type | Justification |
|------------|------|---------------|
| `storage` | permissions | Stores the user's self-hosted Relay URL (`FLOWBEAM_RELAY_URL`), pairing secret, daily credit ceiling, Checkpoint/Full-Auto preference, UTC daily credit spend counter, and rolling 10-minute burst timestamps locally on the device across service worker restarts. |
| `alarms` | permissions | Runs a lightweight 30-second heartbeat alarm so the Manifest V3 background service worker keeps the outbound WebSocket connection (`/v1/ws`) to the user's self-hosted relay alive and refreshes Flow credit telemetry cleanly. |
| `tabs` | permissions | Locates the user's open `https://flow.google.com/*` tab so typed status, credit-quote, generation, and asset-export messages are routed solely to the active Google Flow workspace tab. |
| `scripting` | permissions | Injects the bundled `content-script.js` into an already-open `https://flow.google.com/*` tab right after installation or update so the user does not have to manually reload their active Google Flow project. |
| `https://flow.google.com/*` | host_permissions | Reads visible Flow credit balances, model credit quotes, and user-requested media exports on `https://flow.google.com/*`, and submits user-authorized prompts in the Flow composer. |
| `https://storage.googleapis.com/*` | host_permissions | Follows `https://flow.google.com/asb/*` 302 redirects to pre-signed Google Cloud Storage MP4/image blobs when the user explicitly requests a media export (`flow_download_asset`). |
| `https://*.googleusercontent.com/*` | host_permissions | Downloads user-requested Flow output assets hosted on Google's cookie-isolated media CDN without exposing Google Account login cookies. |
| `https://*.googlevideo.com/*` | host_permissions | Streams user-requested Flow video exports redirected to Google's video delivery CDN during explicit `flow_download_asset` requests. |

## Self-Hosted Relay Endpoints & Environment Reference

For reviewers and self-hosting operators auditing network traffic from `packages/extension`:
- Outbound WebSocket tunnel: `GET /v1/ws` on the user-configured `FLOWBEAM_RELAY_URL`, authenticated with replay-guarded `HMAC-SHA256` handshake tickets (`flowbeam-hmac.*`) derived from `ADMIN_PAIRING_SECRET` rather than sending the raw secret in cleartext subprotocols or duplicate headers.
- Scoped 4-hour token minting: `POST /v1/sessions` returning a short-lived `FLOWBEAM_RELAY_TOKEN` (`fbm_sess_<hex>`).
- Relay client & MCP endpoints consumed downstream: `GET /v1/status`, `POST /v1/intents`, `PUT /v1/assets/:assetId`, `GET /v1/assets/:assetId`, and `POST /mcp`.
- Media export confinement: asset fetches run strictly against same-origin `blob:` URLs or allowlisted Google Flow media hosts (`flow.google.com`, `*.googleusercontent.com`, `*.googleapis.com`, `*.ggpht.com`, `*.gstatic.com`), revalidate post-redirect URLs, and enforce a `50 MB` export cap.
- Packaging validation command: `npm run extension:pack` (`node ./scripts/pack-extension.mjs`).

## Privacy & Data Use

### Data Collection

**Does the extension collect user data?** No third-party or developer data collection. When the user configures their own self-hosted Relay URL, PII-masked Flow credit telemetry and user-requested generated media are transmitted strictly to that user-owned endpoint.

| Data Type | Collected by Developer? | Transmitted to User's Self-Hosted Relay? | Purpose | Shared with Third Parties? |
|-----------|------------------------|------------------------------------------|---------|---------------------------|
| Personally identifiable info | No | No (emails stripped to opaque `ACCT-XXX` alias locally) | Local account alias display only | No |
| Health info | No | No | Not applicable | No |
| Financial info | No | No | Not applicable | No |
| Authentication info | No | No (cookies & Google login tokens never touched; pairing secret authenticates only to user's own relay) | Authenticating user's browser to user's own self-hosted relay | No |
| Personal communications | No | No | Not applicable | No |
| Location | No | No | Not applicable | No |
| Web history | No | No | Not applicable | No |
| User activity | No | No | Not applicable | No |
| Website content | No | Yes (only Flow credit counts, model credit costs, and user-requested generated media assets from `https://flow.google.com/*`) | Core remote MCP bridge & credit budget enforcement | No |

### Data Use Certification
- [x] Data is NOT sold to third parties
- [x] Data is NOT used for purposes unrelated to the extension's core functionality
- [x] Data is NOT used for creditworthiness or lending purposes

## Privacy Policy

**Privacy Policy URL** [REQUIRED]
https://github.com/Vicuko/flowbeam/blob/main/PRIVACY.md

## Distribution

**Visibility**: Public
**Regions**: All regions

## Developer Info

**Publisher Name** [REQUIRED]
Vicuko

**Contact Email** [REQUIRED]
vicuko@users.noreply.github.com

**Support URL / Email** [RECOMMENDED]
https://github.com/Vicuko/flowbeam/issues

**Homepage URL** [RECOMMENDED]
https://github.com/Vicuko/flowbeam

## Version History

| Version | Date | Changes | Status |
|---------|------|---------|--------|
| `0.1.0` | 2026-12-22 | Initial Manifest V3 release with live Google Flow credit telemetry, pre-spend DOM quote verification, Checkpoint/Full-Auto modes, 15–35s CSPRNG pacing, 2-strike 403 circuit breaker, and 1-click 4-hour scoped session token minting. | Draft |

## Review Notes

### Known Issues / Limitations
- Requires an open, signed-in `https://flow.google.com/` tab in the same Chrome profile and a user-deployed FlowBeam Relay Worker URL (`FLOWBEAM_RELAY_URL`).
- Never automates Google sign-in or anti-bot challenges; if a challenge appears on `https://flow.google.com/`, FlowBeam immediately pauses and displays a status notice so the human user can complete it directly in the tab.
