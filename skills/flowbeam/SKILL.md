---
name: flowbeam
description: >-
  Operate Google Flow (Veo 3.1, Omni 1.2, Nano Banana) remotely through the
  zero-trust FlowBeam MCP bridge and CLI with live credit telemetry, mandatory
  maxCredits ceilings, 0-credit model routing, and SHA-256 verified downloads.
---

# FlowBeam Skill — Zero-Trust Google Flow Bridge & Credit Governance

Use this skill whenever generating, quoting, listing, or downloading images and videos from a user's Google Flow session (`Veo 3.1`, `Omni 1.2`, `Nano Banana`) via FlowBeam MCP tools or `npx flowbeam`.

## 1. Verify Configuration & Credentials Safely

FlowBeam connects to the user's private Cloudflare Worker + SQLite Durable Object Relay using two environment variables:

- `FLOWBEAM_RELAY_URL`: HTTPS origin of the private FlowBeam Relay (for example `https://flowbeam-relay.your-subdomain.workers.dev`).
- `FLOWBEAM_RELAY_TOKEN`: Short-lived, credit-capped session token (`fbm_sess_...`) minted from the local Chrome MV3 extension popup.

If `FLOWBEAM_RELAY_TOKEN` is unset or expired:
- **Never** ask the user to paste tokens, `ADMIN_PAIRING_SECRET`, or browser cookies into chat.
- Emit a secure `<credential-card>` prompt on its own line so the secret is stored in the environment's encrypted credential vault:

```html
<credential-card kind="raw_secret" label="FlowBeam Scoped Session Token" env-var="FLOWBEAM_RELAY_TOKEN" reason="Connect FlowBeam CLI and stdio MCP bridge to your private Cloudflare Relay with a short-lived budget-capped token."></credential-card>
```

For local project onboarding without writing secrets to disk, run:

```bash
npx flowbeam init
```

## 2. Step-by-Step Credit-Aware Generation Workflow

### Step 1 — Inspect Live Credit & Tab Health
Check the `PreInvocation` banner or call `flow_status` (MCP) / `npx flowbeam status --one-line` (CLI) before planning renders:
- Confirm `health.tabState === "connected"` and `health.burst10mCount < 5`.
- Check `flowCredits.remaining` and `sessionBudget` (`spent` vs `limit`).
- Inspect `modelsLive` to discover currently active `0`-credit models (such as `Nano Banana 2.1` or `[Lower Priority]` relaxed-queue video tiers).
- Check `autonomyMode`:
  - `"checkpoint"`: Pause for user confirmation after quoting/start-frames before spending credits on final video renders.
  - `"auto"`: Proceed autonomously within the user's requested scope and `sessionBudget.limit`.

### Step 2 — Quote & Storyboard with Low/Zero-Credit Start Frames
1. Run `flow_quote` (`npx flowbeam quote --type image --prompt "..." --max-credits 0`) to confirm live UI cost before dispatching jobs.
2. When producing video scenes, generate a start-frame image first using `Nano Banana 2.1` (or an active `0`-credit image tier) so composition and framing are locked before spending video credits.
3. Capture the returned `assetId` and pass it as `startFrameAssetId` to video generation.

### Step 3 — Dispatch Budgeted Video Generation
Call `flow_generate` with an explicit integer `maxCredits` ceiling:
- Drafts / Previews: prefer `0`-credit `[Lower Priority]` models when listed in `modelsLive`, or `Veo 3.1 - Lite` with tight `maxCredits`.
- Final Masters: escalate to higher-tier models only when budget allows and (in `checkpoint` mode) after user approval.
- Review `_telemetry` on every response to confirm `creditsCharged` and remaining `sessionBudget`.

### Step 4 — Stream & Verify Asset Exports
Call `flow_download_asset` (or `npx flowbeam download <assetId> --out ./output.mp4`):
- Default to `exportTier: "1080p_upscaled"` (`0` extra Flow credits).
- `exportTier: "4k_upscaled_paid"` costs `50` Flow credits and is rejected by protocol validation unless `allowPaid4k: true` is passed after explicit user approval.
- Output paths are sandboxed to `cwd`, `os.tmpdir()`, or optional `FLOWBEAM_DOWNLOAD_DIR` with allowlisted media extensions (`UNSAFE_OUTPUT_PATH` on violations).
- Streamed downloads verify SHA-256 automatically against `X-FlowBeam-Sha256` or intent metadata, discarding temporary files and throwing `INTEGRITY_MISMATCH` on mismatch; confirm the returned byte count and `sha256` digest match expectations.

## 3. Handling Circuit Breakers, Login & CAPTCHA States

| `health.tabState` | Required Agent Action |
| :--- | :--- |
| `connected` | Safe to execute `flow_quote`, `flow_generate`, and `flow_download_asset` within burst and credit limits. |
| `captcha_paused` | **STOP immediately.** Never attempt to solve or bypass the challenge. Tell the user to complete the verification prompt directly in their local `https://flow.google.com/` Chrome tab. |
| `login_required` | **STOP immediately.** Ask the user to sign back into `https://flow.google.com/` in their local isolated Chrome profile. |
| `circuit_open` | **STOP immediately.** Two consecutive `403` strikes tripped the anti-ban circuit breaker. Ask the user to inspect the extension popup on their local Chrome tab before resetting. |
| `offline` | **STOP generation calls.** Ask the user to open `https://flow.google.com/` with the FlowBeam MV3 extension active so the outbound WebSocket reconnects. |

## 4. Zero-Trust Schema Guardrails

`validateAgentIntent` rejects any payload containing executable or scraping fields (`script`, `eval`, `code`, `selector`, `xpath`, `cookies`, `url`). Always send strictly typed intents (`flow_status`, `flow_quote`, `flow_generate`, `flow_list_assets`, `flow_download_asset`) with alphanumeric `assetId` values matching `/^[A-Za-z0-9_-]{3,80}$/`.
