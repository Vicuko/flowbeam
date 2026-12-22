/**
 * FlowBeam Zero-Trust Typed Intent Protocol, Budget Guards, and Web Crypto Helpers.
 *
 * Mirrors the root protocol specification in strict TypeScript for the Cloudflare Worker
 * and SQLite Durable Object relay.
 */

export const PROTOCOL_VERSION = "1.0.0";
export const RELAY_SERVICE_NAME = "flowbeam-relay";
export const RELAY_VERSION = "0.1.0";
export const MCP_PROTOCOL_VERSION = "2025-03-26";

export const ALLOWED_INTENT_ACTIONS = [
  "flow_status",
  "flow_quote",
  "flow_generate",
  "flow_list_assets",
  "flow_download_asset",
] as const;

export type IntentAction = (typeof ALLOWED_INTENT_ACTIONS)[number];

export const ALLOWED_MEDIA_TYPES = ["image", "video"] as const;
export type MediaType = (typeof ALLOWED_MEDIA_TYPES)[number];

export const ALLOWED_EXPORT_TIERS = [
  "270p_gif",
  "720p_original",
  "1080p_upscaled",
  "4k_upscaled_paid",
] as const;
export type ExportTier = (typeof ALLOWED_EXPORT_TIERS)[number];

export const ALLOWED_ASPECT_RATIOS = ["9:16", "16:9", "1:1", "4:5"] as const;
export type AspectRatio = (typeof ALLOWED_ASPECT_RATIOS)[number];

export const FORBIDDEN_INTENT_KEYS = [
  "script",
  "eval",
  "code",
  "selector",
  "xpath",
  "cookies",
  "url",
] as const;

export const ASSET_ID_PATTERN = /^[A-Za-z0-9_-]{3,80}$/;

export const MAX_BURST_10M = 5;
export const MAX_CONSECUTIVE_403_STRIKES = 2;
export const MAX_PROMPT_LENGTH = 4_000;
export const MAX_SESSION_TTL_SEC = 86_400;
export const DEFAULT_SESSION_TTL_SEC = 14_400;
export const DEFAULT_MAX_SESSION_CREDITS = 200;
export const PAID_4K_EXPORT_CREDITS = 50;

export type TabHealthState =
  | "connected"
  | "offline"
  | "login_required"
  | "captcha_paused"
  | "circuit_open";

export type PlanTier = "FREE" | "PRO" | "ULTRA" | "UNKNOWN";

export interface AccountTelemetry {
  protocolVersion: string;
  updatedAt: string;
  accountAlias: string;
  planTier: PlanTier;
  autonomyMode: "auto" | "checkpoint";
  flowCredits: {
    remaining: number | null;
    monthlyAllowance: number | null;
    lastJobDelta: number;
  };
  sessionBudget: {
    spent: number;
    limit: number;
    ttlSec: number;
  };
  dailyBudget: {
    spent: number;
    limit: number;
  };
  modelsLive: Record<string, number>;
  health: {
    tabState: TabHealthState;
    burst10mCount: number;
    burst10mMax: number;
    strikes403: number;
    maxStrikes403: number;
  };
}

export type ValidatedIntent =
  | { action: "flow_status" }
  | { action: "flow_list_assets"; limit: number }
  | {
      action: "flow_download_asset";
      assetId: string;
      exportTier: ExportTier;
      allowPaid4k: boolean;
    }
  | {
      action: "flow_quote" | "flow_generate";
      mediaType: MediaType;
      prompt: string;
      model: string;
      maxCredits: number;
      aspectRatio?: AspectRatio;
      durationSec?: number;
      startFrameAssetId?: string;
    };

export type IntentValidationResult =
  | { ok: true; intent: ValidatedIntent }
  | { ok: false; error: string };

/**
 * Generates a cryptographically strong prefixed token (`fbm_adm_...` or `fbm_sess_...`)
 * using Web Crypto CSPRNG (`crypto.getRandomValues`).
 */
export function generateSecureToken(
  prefix: "fbm_adm" | "fbm_sess" = "fbm_sess",
  byteLength = 24
): string {
  if (prefix !== "fbm_adm" && prefix !== "fbm_sess") {
    throw new Error(`Invalid token prefix: ${String(prefix)}`);
  }
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `${prefix}_${hex}`;
}

/**
 * Generates a CSPRNG opaque job identifier (`job_<24-hex>`).
 */
export function generateJobId(): string {
  const bytes = new Uint8Array(12);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `job_${hex}`;
}

/**
 * Computes lowercase hex SHA-256 digest of a UTF-8 string via Web Crypto.
 * SQLite stores ONLY SHA-256 hashes of session tokens, never raw bearer tokens.
 */
export async function sha256Hex(input: string): Promise<string> {
  const encoded = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", encoded);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Computes lowercase hex SHA-256 digest of a binary Uint8Array via Web Crypto.
 */
export async function sha256BytesHex(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Constant-time secret verification by comparing fixed-length 32-byte SHA-256 digests
 * with `crypto.subtle.timingSafeEqual`. Prevents length and timing side-channels.
 */
export async function verifySecretConstantTime(
  provided: string | null | undefined,
  expected: string | null | undefined
): Promise<boolean> {
  if (
    typeof provided !== "string" ||
    typeof expected !== "string" ||
    provided.length === 0 ||
    expected.length === 0 ||
    expected === "replace-with-32-byte-random-hex"
  ) {
    return false;
  }

  const encoder = new TextEncoder();
  const [providedDigest, expectedDigest] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(provided)),
    crypto.subtle.digest("SHA-256", encoder.encode(expected)),
  ]);

  return crypto.subtle.timingSafeEqual(providedDigest, expectedDigest);
}

export function isValidAssetId(assetId: unknown): assetId is string {
  return typeof assetId === "string" && ASSET_ID_PATTERN.test(assetId);
}

function toSafeNonNegativeInt(value: unknown, fallback: number | null): number | null {
  const num = Number(value);
  return Number.isFinite(num) && num >= 0 ? Math.floor(num) : fallback;
}

/**
 * Sanitizes account status telemetry so raw email addresses, cookies, or tokens
 * can never be persisted or returned in a status snapshot.
 */
export function sanitizeAccountTelemetry(rawInput: unknown = {}): AccountTelemetry {
  const raw =
    rawInput && typeof rawInput === "object" && !Array.isArray(rawInput)
      ? (rawInput as Record<string, unknown>)
      : {};

  const aliasRaw = String(raw.accountAlias ?? "FLOW-USER").trim();
  const safeAlias = aliasRaw.includes("@")
    ? `ACCT-${(aliasRaw.split("@")[0] ?? "").slice(0, 3).toUpperCase() || "USR"}`
    : aliasRaw.replace(/[^A-Za-z0-9_-]/g, "").slice(0, 24) || "FLOW-USER";

  const tierUpper = String(raw.planTier ?? "").toUpperCase();
  const planTier: PlanTier =
    tierUpper === "FREE" || tierUpper === "PRO" || tierUpper === "ULTRA" || tierUpper === "UNKNOWN"
      ? tierUpper
      : "UNKNOWN";

  const modelsLive: Record<string, number> = {};
  if (raw.modelsLive && typeof raw.modelsLive === "object" && !Array.isArray(raw.modelsLive)) {
    for (const [modelName, creditCost] of Object.entries(
      raw.modelsLive as Record<string, unknown>
    )) {
      const cleanName = String(modelName)
        .replace(/[^\w\s.[\]()/-]/g, "")
        .trim()
        .slice(0, 64);
      const cleanCost = toSafeNonNegativeInt(creditCost, null);
      if (cleanName && cleanCost !== null) {
        modelsLive[cleanName] = cleanCost;
      }
    }
  }

  const flowCreditsRaw =
    raw.flowCredits && typeof raw.flowCredits === "object"
      ? (raw.flowCredits as Record<string, unknown>)
      : {};
  const sessionBudgetRaw =
    raw.sessionBudget && typeof raw.sessionBudget === "object"
      ? (raw.sessionBudget as Record<string, unknown>)
      : {};
  const dailyBudgetRaw =
    raw.dailyBudget && typeof raw.dailyBudget === "object"
      ? (raw.dailyBudget as Record<string, unknown>)
      : {};
  const healthRaw =
    raw.health && typeof raw.health === "object"
      ? (raw.health as Record<string, unknown>)
      : {};

  const rawTabState = String(healthRaw.tabState ?? "");
  const tabState: TabHealthState =
    rawTabState === "connected" ||
    rawTabState === "offline" ||
    rawTabState === "login_required" ||
    rawTabState === "captcha_paused" ||
    rawTabState === "circuit_open"
      ? rawTabState
      : "offline";

  const deltaNum = Number(flowCreditsRaw.lastJobDelta);

  return {
    protocolVersion: PROTOCOL_VERSION,
    updatedAt: typeof raw.updatedAt === "string" ? raw.updatedAt : new Date().toISOString(),
    accountAlias: safeAlias,
    planTier,
    autonomyMode: raw.autonomyMode === "auto" ? "auto" : "checkpoint",
    flowCredits: {
      remaining: toSafeNonNegativeInt(flowCreditsRaw.remaining, null),
      monthlyAllowance: toSafeNonNegativeInt(flowCreditsRaw.monthlyAllowance, null),
      lastJobDelta: Number.isFinite(deltaNum) ? Math.trunc(deltaNum) : 0,
    },
    sessionBudget: {
      spent: toSafeNonNegativeInt(sessionBudgetRaw.spent, 0) ?? 0,
      limit: toSafeNonNegativeInt(sessionBudgetRaw.limit, 0) ?? 0,
      ttlSec: toSafeNonNegativeInt(sessionBudgetRaw.ttlSec, 0) ?? 0,
    },
    dailyBudget: {
      spent: toSafeNonNegativeInt(dailyBudgetRaw.spent, 0) ?? 0,
      limit: toSafeNonNegativeInt(dailyBudgetRaw.limit, 500) ?? 500,
    },
    modelsLive,
    health: {
      tabState,
      burst10mCount: toSafeNonNegativeInt(healthRaw.burst10mCount, 0) ?? 0,
      burst10mMax: MAX_BURST_10M,
      strikes403: toSafeNonNegativeInt(healthRaw.strikes403, 0) ?? 0,
      maxStrikes403: MAX_CONSECUTIVE_403_STRIKES,
    },
  };
}

/**
 * Strictly validates an incoming agent RPC intent before queueing or forwarding to Chrome.
 */
export function validateAgentIntent(payload: unknown): IntentValidationResult {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return { ok: false, error: "Intent payload must be a JSON object." };
  }

  const record = payload as Record<string, unknown>;
  const actionRaw = String(record.action ?? "").trim();
  if (!(ALLOWED_INTENT_ACTIONS as readonly string[]).includes(actionRaw)) {
    return { ok: false, error: `Unsupported intent action "${actionRaw}".` };
  }
  const action = actionRaw as IntentAction;

  for (const forbiddenKey of FORBIDDEN_INTENT_KEYS) {
    if (Object.prototype.hasOwnProperty.call(record, forbiddenKey)) {
      return {
        ok: false,
        error: `Forbidden field "${forbiddenKey}" rejected by zero-trust schema.`,
      };
    }
  }

  if (action === "flow_status") {
    return { ok: true, intent: { action } };
  }

  if (action === "flow_list_assets") {
    const limit = record.limit === undefined ? 20 : Number(record.limit);
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) {
      return { ok: false, error: "limit must be an integer between 1 and 100." };
    }
    return { ok: true, intent: { action, limit } };
  }

  if (action === "flow_download_asset") {
    const assetId = String(record.assetId ?? "").trim();
    if (!ASSET_ID_PATTERN.test(assetId)) {
      return {
        ok: false,
        error: "assetId must be an alphanumeric identifier (no paths allowed).",
      };
    }
    const exportTierRaw = record.exportTier ? String(record.exportTier) : "1080p_upscaled";
    if (!(ALLOWED_EXPORT_TIERS as readonly string[]).includes(exportTierRaw)) {
      return { ok: false, error: `Invalid exportTier "${exportTierRaw}".` };
    }
    const exportTier = exportTierRaw as ExportTier;
    const allowPaid4k = Boolean(record.allowPaid4k);
    if (exportTier === "4k_upscaled_paid" && !allowPaid4k) {
      return {
        ok: false,
        error:
          "4k_upscaled_paid costs 50 Flow credits; pass allowPaid4k: true explicitly after confirmation.",
      };
    }
    return { ok: true, intent: { action, assetId, exportTier, allowPaid4k } };
  }

  const mediaTypeRaw = String(record.mediaType ?? "").trim();
  if (!(ALLOWED_MEDIA_TYPES as readonly string[]).includes(mediaTypeRaw)) {
    return { ok: false, error: 'mediaType must be "image" or "video".' };
  }
  const mediaType = mediaTypeRaw as MediaType;

  const prompt = String(record.prompt ?? "").trim();
  if (!prompt || prompt.length > MAX_PROMPT_LENGTH) {
    return {
      ok: false,
      error: `prompt is required and must be <= ${MAX_PROMPT_LENGTH} characters.`,
    };
  }

  const defaultModel = mediaType === "image" ? "Nano Banana 2.1" : "Veo 3.1 - Lite";
  const model = String(record.model ?? defaultModel).trim();
  if (model.length < 2 || model.length > 64 || /[<>`$]/.test(model)) {
    return { ok: false, error: "Invalid model identifier." };
  }

  const maxCredits = Number(record.maxCredits);
  if (!Number.isInteger(maxCredits) || maxCredits < 0 || maxCredits > 500) {
    return {
      ok: false,
      error: "maxCredits is mandatory and must be an integer between 0 and 500.",
    };
  }

  let aspectRatio: AspectRatio | undefined;
  if (record.aspectRatio !== undefined) {
    const arRaw = String(record.aspectRatio);
    if (!(ALLOWED_ASPECT_RATIOS as readonly string[]).includes(arRaw)) {
      return {
        ok: false,
        error: `aspectRatio must be one of ${ALLOWED_ASPECT_RATIOS.join(", ")}.`,
      };
    }
    aspectRatio = arRaw as AspectRatio;
  }

  let durationSec: number | undefined;
  if (record.durationSec !== undefined) {
    durationSec = Number(record.durationSec);
    if (!Number.isInteger(durationSec) || durationSec < 3 || durationSec > 15) {
      return {
        ok: false,
        error: "durationSec must be an integer between 3 and 15 seconds.",
      };
    }
  }

  let startFrameAssetId: string | undefined;
  if (record.startFrameAssetId !== undefined) {
    startFrameAssetId = String(record.startFrameAssetId).trim();
    if (!ASSET_ID_PATTERN.test(startFrameAssetId)) {
      return {
        ok: false,
        error: "startFrameAssetId must be a safe alphanumeric identifier.",
      };
    }
  }

  return {
    ok: true,
    intent: {
      action,
      mediaType,
      prompt,
      model,
      maxCredits,
      ...(aspectRatio !== undefined ? { aspectRatio } : {}),
      ...(durationSec !== undefined ? { durationSec } : {}),
      ...(startFrameAssetId !== undefined ? { startFrameAssetId } : {}),
    },
  };
}
