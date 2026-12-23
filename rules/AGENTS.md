# FlowBeam Operating Rules (`rules/AGENTS.md`)

Always follow these zero-trust and credit-governance invariants whenever interacting with Google Flow through the FlowBeam MCP server, CLI (`npx flowbeam`), or HTTP Relay:

## 1. Check Live Credit Telemetry Before Spending
1. **Inspect Telemetry First**: Before calling `flow_generate`, read the `PreInvocation` status banner (`FlowBeam [ALIAS · TIER]: <remaining> cr left | Session: <spent>/<limit> cr | Burst 10m: <n>/5 | Tab: <state>`), read `flow://account/status`, or invoke `flow_status`.
2. **Track Piggybacked `_telemetry`**: Every FlowBeam MCP tool response embeds updated `_telemetry` (`flowCredits.remaining`, `sessionBudget.spent`, `sessionBudget.limit`, `modelsLive`, `health`). Reconcile remaining session and monthly credits after every call.
3. **Mandatory `maxCredits` Ceiling**: Pass an explicit finite integer `maxCredits` (`0` to `500`) on every `flow_quote` and `flow_generate` request. Run `flow_quote` first whenever exact model pricing is uncertain or before multi-clip batches.

## 2. Conserve Monthly Google Flow Allowance
1. **Prefer `0-Credit` Tiers First**: Inspect `modelsLive` for `0`-credit options (such as `[Lower Priority]` relaxed-queue tiers or `0`-credit image models) whenever conserving monthly credits or iterating on drafts.
2. **Start-Frame First (`Nano Banana` -> `Veo 3.1`)**: Generate and validate still keyframes with `Nano Banana 2.1` first, then pass `startFrameAssetId` into `Veo 3.1 - Lite` before escalating to high-credit `Veo 3.1 - Quality` renders.
3. **Zero-Credit `1080p_upscaled` Default Exports**: Use `exportTier: "1080p_upscaled"` (`0` credits) by default on `flow_download_asset`. Never set `exportTier: "4k_upscaled_paid"` (`50` Flow credits) or `allowPaid4k: true` without explicit user confirmation.

## 3. Zero-Trust Secret Handling (Zero Cookies, Zero Chat Secrets)
1. **Never Touch Browser Credentials**: Never request, export, or inspect Google session cookies, `localStorage`, DBSC keys, or `ADMIN_PAIRING_SECRET`. Only short-lived, budget-capped `fbm_sess_<hex>` tokens may be used by agents.
2. **Use `<credential-card>` When Token Is Missing**: If `FLOWBEAM_RELAY_TOKEN` is missing or expired in a remote cloud environment, **never** ask the user to paste a bearer token in chat. Emit an encrypted credential card on its own line (substituting the user's configured Relay hostname in `allowed-hosts` for HTTP secrets, or `raw_secret` for stdio CLI use):

```html
<credential-card kind="raw_secret" label="FlowBeam Scoped Session Token" env-var="FLOWBEAM_RELAY_TOKEN" reason="Authenticate zero-trust FlowBeam MCP requests against your private Cloudflare Relay without exposing Google cookies."></credential-card>
```
3. **Sandboxed Downloads & Remote HTTPS Only**: `flow_download_asset` writes only allowlisted media extensions (`.mp4`, `.webm`, `.gif`, `.png`, `.jpg`, `.jpeg`, `.webp`, `.bin`) strictly inside `cwd`, `os.tmpdir()`, or `FLOWBEAM_DOWNLOAD_DIR` (rejecting dot-segments, traversal, and symlink escapes with `UNSAFE_OUTPUT_PATH`). Non-loopback Relay URLs must use `https://` (`INSECURE_RELAY_URL`).

## 4. Respect Autonomy Modes, Rate Health & CAPTCHA Pauses
1. **`checkpoint` vs `auto` Mode**: When `_telemetry.autonomyMode` is `"checkpoint"`, treat storyboard/start-frame approval and paid video rendering as explicit human-reviewed milestones; do not queue unapproved batch renders.
2. **Burst & Jitter Discipline**: Keep generation bursts within `5` jobs per `10` minutes (`health.burst10mCount < health.burst10mMax`). Never attempt to bypass the extension's `15–35s` CSPRNG human jitter.
3. **Immediate Stop on Tab Blocks**: If `health.tabState` is `"captcha_paused"`, `"login_required"`, `"circuit_open"` (2 consecutive `403` strikes), or `"offline"`, stop issuing `flow_generate` calls immediately and ask the user to resolve the prompt directly inside their local `https://flow.google.com/` Chrome tab. Never attempt automated CAPTCHA or login bypasses.
