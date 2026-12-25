# Chrome Web Store Listing — FlowBeam — Remote MCP Bridge for Google Flow

> Last Updated: 2026-12-24

## Store Listing

**Extension Name** [REQUIRED]
FlowBeam — Remote MCP Bridge for Google Flow

**Short Description** [REQUIRED]
Zero-trust remote MCP bridge & live credit telemetry for Google Flow. Zero cookies or auth tokens ever leave Chrome.

**Detailed Description** [REQUIRED]
Connect your active Google Flow creative workspace and monthly credits to your own remote development environments and Model Context Protocol (MCP) tools without ever exporting browser cookies or opening local debugging ports.

FEATURES
• Accurate Flow Credit Telemetry — View your dedicated Google Flow credits separately from Google One AI Credits, alongside your plan tier and live per-model generation costs, before running a single prompt.
• Pre-Spend Credit Quotes & Static-First Storyboarding — Preview exact credit costs before generating, compose consistent 0-credit static character and set keyframes with up to 3 reference ingredients, and attach approved start frames directly into video generations without risking unanchored credit spend.
• Background Tab Autonomy & Sticky Project Pinning — Keep working in other browser tabs while FlowBeam stays pinned to your chosen Google Flow project tab, or automatically reopens your project in an unfocused background tab when Chrome is running.
• Human-First Spend Controls — Stay in Checkpoint mode to approve or reject credit-spending requests with one click in the popup, or switch to Full-Auto within strict session and daily credit caps.
• Flexible Scoped Access Tokens — Mint revocable agent tokens for 1 hour (short-term), 4 hours (mid-term), 12 hours (long-term), custom durations, or continuous workflows, each capped to a credit budget you choose.
• Multi-Token Dashboard & Instant Revocation — Inspect all active tokens in one list and revoke individual tokens or all sessions immediately from the toolbar popup.
• Account Safety Guardrails — Built-in natural pacing between generations, a rolling 10-minute burst limit, and an automatic pause whenever Google Flow asks for human verification.
• Zero-Cost Default Media Exports — Streams completed videos and images at 1080p Upscaled (0 extra credits) with cryptographic integrity checks while blocking paid 4K exports unless you explicitly opt in.

HOW TO USE
1. Deploy your private self-hosted FlowBeam Relay to your own Cloudflare account.
2. Open https://flow.google.com/ in Chrome, sign in directly in your browser, and click the FlowBeam icon in your toolbar.
3. Enter your self-hosted Relay URL, pairing secret, and daily credit limit, then click Save & Connect Relay.
4. Select a token duration and credit allowance, click Mint Agent Token, and paste the token into your remote CLI or MCP client.

PRIVACY
FlowBeam does not collect, store, or sell personal data, and the developers operate zero analytics or proxy servers. Your settings stay locally on your device, and until you configure your own self-hosted Relay URL, FlowBeam makes zero external network requests. Browser cookies, Google sign-in credentials, raw email addresses, and browsing activity on other websites are never read or transmitted.

PERMISSIONS EXPLAINED
• Access to flow.google.com — Reads visible Google Flow credit balances and model credit quotes, attaches user-selected project start frames and reference images, enters user-authorized prompts, and detects completed media tiles in your pinned Google Flow tab.
• Access to storage.googleapis.com, googleusercontent.com, and googlevideo.com — Follows Google Flow media export redirects solely when you or your authorized token request a download of a generated video or image.
• Storage, Tabs, Scripting, and Alarms — Saves your local relay preferences and daily credit counters on your computer, pins your active Google Flow project tab across multi-tab sessions (or opens a background Flow tab when none is open), connects cleanly without forcing a page reload, and keeps your self-hosted relay connection responsive in the background.

SUPPORT & DISCLAIMER
Open-source repository, documentation, and issue tracker: https://github.com/Vicuko/flowbeam/issues
FlowBeam is an independent open-source project and is not affiliated with, sponsored by, or endorsed by Google LLC.

Version 0.1.22 — Hardened immediate post-generation `1080p_upscaled` video stream resolution in `<flow-agent-chat-page>` so `flowbeam download` waits up to 10 seconds for the target tile's lazy `<video src>` stream instead of falling back to an earlier chat bubble's `<video>`, and added `--asset <assetId>` CLI flag support alongside positional `<assetId>`.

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
| Submission ZIP Package (`v0.1.13`) | 10 files (`~245 KB`) | ✅ Ready (`npm run extension:pack`) | `dist/flowbeam-extension-v0.1.13.zip` |
| Screenshot 1 [REQUIRED] | 1280×800 | 🟡 Capture before upload | `store-assets/screenshot-1-popup-telemetry.png` |
| Screenshot 2 [RECOMMENDED] | 1280×800 | 🟡 Capture before upload | `store-assets/screenshot-2-multi-token-sessions.png` |
| Screenshot 3 [RECOMMENDED] | 1280×800 | 🟡 Capture before upload | `store-assets/screenshot-3-checkpoint-approval.png` |
| Small Promo Tile [RECOMMENDED] | 440×280 | ⬜ Optional | `store-assets/promo-small-440x280.png` |

### Screenshot Notes
1. **Screenshot 1 (`1280×800`)**: Chrome window on `https://flow.google.com/` with the FlowBeam popup open displaying Live Flow Telemetry (`ACCT-XXX · ULTRA`, separated Google Flow Credits vs. Google One AI Credits, UTC daily cap, 10-minute burst meter, and green `Flow Connected` + `WS Connected` pills).
2. **Screenshot 2 (`1280×800`)**: Scoped Agent Access card showing the duration selector (`1h`, `4h`, `12h`, `Undefined`, `Custom`) and the Active Tokens list with individual `Revoke` and `Revoke All` controls.
3. **Screenshot 3 (`1280×800`)**: Checkpoint approval banner inside the FlowBeam popup displaying an incoming video generation request with its pre-verified credit quote (`5 credits`) and `Approve` / `Reject` buttons.

## Permissions Justification

| Permission | Type | Justification |
|------------|------|---------------|
| `storage` | permissions | Saves the user's self-hosted Relay URL (`FLOWBEAM_RELAY_URL`), pairing secret, daily credit ceiling, Checkpoint/Full-Auto mode, active token previews, pinned project tab metadata, UTC daily credit spend counter, and rolling 10-minute burst timestamps locally on the device. |
| `alarms` | permissions | Runs a 30-second background heartbeat so the outbound connection to the user's self-hosted relay stays responsive and refreshes live Google Flow credit telemetry. |
| `tabs` | permissions | Pins the user's chosen `https://flow.google.com/fx/tools/flow/project/*` tab across multi-tab sessions—or opens an unfocused background `https://flow.google.com/*` tab when none is open—so status, credit-quote, generation, and media-export requests never interrupt other tabs. |
| `scripting` | permissions | Connects `content-script.js` and dispatches non-destructive composer updates inside the pinned `https://flow.google.com/*` tab in the background without stealing window focus or forcing a page reload. |
| `https://flow.google.com/*` | host_permissions | Reads visible Google Flow credit balances, plan tier, and composer credit quotes, attaches user-requested project start frames and reference ingredients, submits user-authorized prompts, and initiates user-requested media exports on `https://flow.google.com/*`. |
| `https://storage.googleapis.com/*` | host_permissions | Follows `https://flow.google.com/asb/*` HTTP 302 redirects to pre-signed Google Cloud Storage MP4 and image blobs solely when the user requests a media export (`flow_download_asset`). |
| `https://*.googleusercontent.com/*` | host_permissions | Downloads user-requested Google Flow output media hosted on Google's cookie-isolated content delivery domain without accessing Google Account sign-in cookies. |
| `https://*.googlevideo.com/*` | host_permissions | Streams user-requested Google Flow MP4 video exports redirected to Google's video delivery domain during explicit `flow_download_asset` downloads. |

## Self-Hosted Relay Endpoints & Environment Reference

For reviewers and self-hosting operators auditing network traffic from `packages/extension`:
- Outbound WebSocket tunnel: `GET /v1/ws` on the user-configured `FLOWBEAM_RELAY_URL`, authenticated with replay-guarded `HMAC-SHA256` subprotocol tickets (`flowbeam-secret.*` / `flowbeam-hmac.*`) derived from `ADMIN_PAIRING_SECRET`.
- Scoped session management: `POST /v1/sessions` (mints `FLOWBEAM_RELAY_TOKEN` as `fbm_sess_<hex>` with configurable TTL), `GET /v1/sessions` (lists active masked tokens), `DELETE /v1/sessions/:sessionId` (per-token revocation), and `DELETE /v1/sessions` (revoke all).
- Relay client & MCP endpoints consumed downstream: `GET /v1/status`, `POST /v1/intents`, `PUT /v1/assets/:assetId`, `GET /v1/assets/:assetId`, and `POST /mcp`.
- Media export confinement: asset fetches run strictly against same-origin `blob:` URLs or allowlisted Google Flow media hosts (`flow.google.com`, `storage.googleapis.com`, `*.googleusercontent.com`, `*.googlevideo.com`, `*.ggpht.com`, `*.gstatic.com`), revalidate post-redirect URLs, verify `SHA-256` digests, and enforce a `50 MB` export cap.
- Clean CWS ZIP builder: `npm run extension:pack` (`node ./scripts/pack-extension.mjs` -> `dist/flowbeam-extension-v0.1.13.zip`, excluding `.git/`, `node_modules/`, tests, and markdown docs).

## Privacy & Data Use

### Data Collection

**Does the extension collect user data?** No developer or third-party data collection. Until the user enters and saves their own self-hosted `FLOWBEAM_RELAY_URL`, the extension performs zero external network requests. Once configured, PII-masked Flow credit telemetry and user-requested generated media are sent strictly to that user-owned relay endpoint.

| Data Type | Collected by Developer? | Transmitted to User's Self-Hosted Relay? | Purpose | Shared with Third Parties? |
|-----------|------------------------|------------------------------------------|---------|---------------------------|
| Personally identifiable info | No | No (emails stripped locally to opaque `ACCT-XXX` alias) | Local masked account alias display only | No |
| Health info | No | No | Not applicable | No |
| Financial info | No | No | Not applicable | No |
| Authentication info | No | No (browser cookies & Google login tokens never read; pairing secret authenticates only to user's own relay) | Authenticating user's browser to user's own self-hosted relay | No |
| Personal communications | No | No | Not applicable | No |
| Location | No | No | Not applicable | No |
| Web history | No | No | Not applicable | No |
| User activity | No | No | Not applicable | No |
| Website content | No | Yes (only Flow credit counts, model credit quotes, and user-requested generated media from `https://flow.google.com/*`) | Core remote MCP bridge & credit budget enforcement | No |

### Data Use Certification
- [x] Data is NOT sold to third parties
- [x] Data is NOT used for purposes unrelated to the extension's core functionality
- [x] Data is NOT used for creditworthiness or lending purposes

## Privacy Policy

**Privacy Policy URL** [REQUIRED]
https://github.com/Vicuko/flowbeam/blob/main/PRIVACY.md

## Distribution

**Visibility**: Public (make `https://github.com/Vicuko/flowbeam` public prior to submitting so `PRIVACY.md` and `issues` return HTTP `200`)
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
| `0.1.22` | 2026-12-25 | Prevent immediate post-render `resolveVideoStreamUrlFromCard()` downloads from falling back to unrelated pre-existing `<video>` elements in `<flow-chat-feed>`, extend lazy stream mount polling to `10s`, and accept `--asset <assetId>` in `flowbeam download`. | Ready to Package |
| `0.1.21` | 2026-12-25 | Preserve `.ProseMirror-focused` when closing the CDK Settings overlay (preventing `document.activeElement.blur()` from disabling ProseMirror's `DOMObserver` in background tabs) and dispatch synthetic `FocusEvent('focus')` + async `95ms` `MutationObserver` flush in MAIN world on `set_prompt`. | Superseded |
| `0.1.20` | 2026-12-24 | Restore `DOMObserver` `insertText` (`setEditableText`) for prompt text population on `<flow-rich-text-editor>` when `pmViewDesc` is Closure-minified (ensuring Angular's reactive prompt control updates identically to `/video` batch generations) and add 10-second fast-fail `SUBMIT_NOT_ACCEPTED` diagnostics instead of waiting `190s` on unaccepted submissions. | Superseded |
| `0.1.19` | 2026-12-24 | Use two-frame `DOMObserver` `insertText` (`'/' -> '/<command>'`) for slash-command chip activation (since ProseMirror slash-suggestion plugins ignore `ClipboardEvent('paste')`), ignore `0×0` hidden `.settings-trigger-button` elements while in Agent conversational mode, and target `<flow-base-prompt-box>` directly. | Superseded |
| `0.1.18` | 2026-12-24 | Dispatch composer prompt submission in MAIN world (`submit_composer`) on the bottom-most visible `Start generation` control outside `<flow-chat-feed>`, exclude `.mat-mdc-button-disabled` interactive disabled buttons, and allow `findComposerContainer()` to climb up to `depth < 8` outside `<flow-chat-feed>` so outer composer toolbar actions are always reachable. | Superseded |
| `0.1.17` | 2026-12-24 | Added Closure-resilient deep `EditorView` inspection plus MAIN-world `ClipboardEvent('paste')` / `beforeinput` prompt insertion for unfocused background tabs when `pmViewDesc` is minified, scoped `.direct-command-chip` lookup outside `<flow-chat-feed>` request bubbles, and recognized `<flow-chat-media-gallery>` media outputs. | Superseded |
| `0.1.16` | 2026-12-24 | Filter `executeProseMirrorMainWorldOp` strictly to elements owning a live ProseMirror `EditorView` (preventing `<flow-editable-text>` nav-rail title inputs in document order from causing `no_pm_view` fallback), exclude `<flow-agent-session-thumbnail>` sidebar history images from canvas asset scraping, and exclude Agent sparkle icons from submit button matching. | Superseded |
| `0.1.15` | 2026-12-24 | Discover virtualized scroll containers directly from `<flow-video-tile>` and custom `<flow-*>` canvas tiles when `<flow-grid-tile-container>` is absent (`grid=0`), scope Generate button lookup inside the composer with ProseMirror `InputEvent` + `Enter` submit confirmation, and support shadow-DOM / `srcset` / `data:image` keyframe cards. | Superseded |
| `0.1.14` | 2026-12-24 | Bound `findComposerContainer()` strictly to the prompt bar on Angular `<app-root>` layouts and detect `<flow-image-tile>`, `<flow-collection-tile>`, CSS background-image tiles, and `/asb/` image cards during `0`-credit `Nano Banana` static keyframe generation. | Superseded |
| `0.1.13` | 2026-12-24 | Added fail-closed `startFrameAssetId` and `referenceAssetIds` (`1..3` ingredients) project canvas attachment for Static-First image-to-video pipelines (`START_FRAME_NOT_FOUND` / `REFERENCE_ASSET_NOT_FOUND` / `ASSET_ATTACHMENT_FAILED`), plus autonomous unfocused background tab launch when zero Flow tabs are open. | Superseded |
| `0.1.12` | 2026-12-24 | Pin the working Google Flow `/project/*` tab ID across multi-tab sessions (`pinnedFlowTabId`), ignore unpinned tab telemetry overrides, automatically fail over when a pinned tab closes, and surface a 1-click **Pin Active Tab** switcher when multiple Flow tabs are open. | Superseded |
| `0.1.11` | 2026-12-24 | Sweep Google Flow's virtualized project scroll container and anchor generation polling at `scrollHeight` (bottom) where new video tiles append in projects with `4+` clips. | Superseded |
| `0.1.10` | 2026-12-24 | Strip adjacent `<mat-icon>` glyph names (such as `close` in `/videoclose`) when verifying active `.direct-command-chip` state and clear residual backdrops before opening Settings. | Superseded |
| `0.1.9` | 2026-12-24 | Added ProseMirror `EditorView` transaction bridge for unfocused background-tab `/video` command opening and non-destructive prompt updates that preserve inline `.direct-command-chip` nodes. | Superseded |
| `0.1.8` | 2026-12-24 | Added unfocused background-tab ProseMirror `/` command insertion, bilingual project canvas auto-open, main-canvas vs. docked-panel composer disambiguation, and settings-overlay fallback. | Superseded |
| `0.1.7` | 2026-12-24 | Re-activates the `/video` direct-command chip automatically across consecutive multi-clip batch generations after Google Flow clears the ProseMirror composer, preventing unintended fallback into conversational `Omni 1.2 Flash` confirmation prompts. | Superseded |
| `0.1.6` | 2026-12-24 | Eliminated multi-video-tile `assetId` collisions when Google Flow assigns generic `"Generated video"` labels across consecutive clips, and hardened automatic return from detail player view to the project grid. | Superseded |
| `0.1.5` | 2026-12-24 | Follow `flow.google.com/asb/*` HTTP 302 media export redirects in the MV3 service worker with narrow Google media CDN host permissions, post-redirect host validation, `50 MB` size cap, and `SHA-256` verification. | Superseded |
| `0.1.4` | 2026-12-24 | Added zero-cookie service worker and relay media ingestion support for cross-origin pre-signed Google CDN MP4 streams. | Superseded |
| `0.1.3` | 2026-12-24 | Added support for Google Flow Agent-First `/video`, `/image`, and `/animate` slash-command chips and `<flow-video-tile>` MP4 stream resolution. | Superseded |
| `0.1.2` | 2026-12-24 | Eliminated Chrome 60-second background-tab timer throttling during quote and generation polling and added automatic content-script hot-upgrade on build mismatch. | Superseded |
| `0.1.1` | 2026-12-24 | Added multi-token active session dashboard with per-token revocation, configurable token durations (`1h`, `4h`, `12h`, `Undefined`, `Custom`), separated Google Flow vs. Google One AI credit telemetry, and stale background worker reload banner. | Superseded |
| `0.1.0` | 2026-12-22 | Initial Manifest V3 release with live Google Flow credit telemetry, pre-spend quote verification, Checkpoint/Full-Auto modes, 15–35s pacing jitter, 2-strike 403 circuit breaker, and scoped session token minting. | Draft |

## Review Notes

### Copy-Paste Reviewer Instructions (Chrome Developer Dashboard -> "Instructions for Reviewers")
1. FlowBeam connects an active `https://flow.google.com/` tab to a user-owned, self-hosted Cloudflare Worker relay (`https://github.com/Vicuko/flowbeam`). No developer-hosted backend exists, and zero external network calls are made until a user saves their own Relay URL.
2. **Immediate Local Verification (No Relay Required)**:
   - Install the extension, open `https://flow.google.com/` (signed in or signed out), and click the FlowBeam toolbar icon.
   - Verify the popup renders Live Flow Telemetry, status pills (`Flow Connected` / `Login Required`), Autonomy Mode toggle (`Checkpoint` / `Full-Auto`), Token Duration selector (`1h`, `4h`, `12h`, `Undefined`, `Custom`), and Circuit Breaker status feedback with zero console errors and zero external network traffic.
3. **Optional Full Relay Pairing Verification**:
   - Deploy `packages/relay` to any free Cloudflare Workers account via `npx wrangler deploy` + `npx wrangler secret put ADMIN_PAIRING_SECRET`, paste the Worker URL and secret into the popup, click **Save & Connect Relay**, and click **Mint Agent Token**.

### Known Issues / Limitations
- **Autonomous Background Capabilities (`v0.1.12`–`v0.1.13`)**: When Chrome is running with a signed-in `https://flow.google.com/` profile and a user-deployed FlowBeam Relay Worker (`FLOWBEAM_RELAY_URL`), FlowBeam runs 100% autonomously in unfocused background tabs—including sticky `/project/*` tab pinning, automatic background tab creation when zero Flow tabs are open, `0`-credit static anchor/keyframe generation (`Nano Banana 2.1`), fail-closed `startFrameAssetId` & `referenceAssetIds` (`1..3`) attachment into `Veo 3.1`, and `1080p_upscaled` media export streaming.
- **Human-Only Boundaries**: Never automates initial Google sign-in (`login_required`) or anti-bot verification challenges (`captcha_paused`); if either appears, FlowBeam pauses immediately for human action in the browser tab. `Checkpoint` spend approvals, `2`-strike `403` circuit-breaker resets (`circuit_open`), waking a closed browser / sleeping computer, and interactive Scene Builder timeline extension (`extendAssetId`) also remain explicit human-controlled boundaries.
- Ensure the `Contact Email` set in the Chrome Web Store Developer Dashboard is an actively monitored inbox (GitHub `noreply` addresses cannot receive CWS policy emails).
