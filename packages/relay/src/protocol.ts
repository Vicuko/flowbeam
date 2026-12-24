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
export const MAX_REFERENCE_ASSETS = 3;
export const MAX_SESSION_TTL_SEC = 31_536_000;
export const DEFAULT_SESSION_TTL_SEC = 14_400;
export const DEFAULT_MAX_SESSION_CREDITS = 200;
export const PAID_4K_EXPORT_CREDITS = 50;

export type TabHealthState =
  | "connected"
  | "offline"
  | "login_required"
  | "captcha_paused"
  | "circuit_open";

export type PlanTier = "FREE" | "PLUS" | "PRO" | "ULTRA" | "UNKNOWN";

export interface AccountTelemetry {
  protocolVersion: string;
  updatedAt: string;
  accountAlias: string;
  planTier: PlanTier;
  autonomyMode: "auto" | "checkpoint";
  flowCredits: {
    remaining: number | null;
    monthlyAllowance: number | null;
    aiCredits?: number;
    lastJobDelta: number;
  };
  sessionBudget: {
    spent: number;
    limit: number;
    ttlSec: number;
    unexpiring?: boolean;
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
      referenceAssetIds?: string[];
    };

export type IntentValidationResult =
  | { ok: true; intent: ValidatedIntent }
  | { ok: false; error: string };

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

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
  return `${prefix}_${bytesToHex(bytes)}`;
}

/**
 * Generates a CSPRNG opaque job identifier (`job_<24-hex>`).
 */
export function generateJobId(): string {
  const bytes = new Uint8Array(12);
  crypto.getRandomValues(bytes);
  return `job_${bytesToHex(bytes)}`;
}

/**
 * Computes lowercase hex SHA-256 digest of a UTF-8 string via Web Crypto.
 * SQLite stores ONLY SHA-256 hashes of session tokens, never raw bearer tokens.
 */
export async function sha256Hex(input: string): Promise<string> {
  const encoded = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", encoded);
  return bytesToHex(new Uint8Array(digest));
}

/**
 * Computes lowercase hex SHA-256 digest of a binary Uint8Array via Web Crypto.
 */
export async function sha256BytesHex(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return bytesToHex(new Uint8Array(digest));
}

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/**
 * O(1)-memory incremental FIPS 180-4 SHA-256 hasher used as fallback when
 * runtime-native `crypto.DigestStream` is unavailable.
 */
export class IncrementalSha256 {
  private readonly state = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);
  private readonly block = new Uint8Array(64);
  private readonly schedule = new Uint32Array(64);
  private blockLen = 0;
  private totalBytes = 0;

  private compress(): void {
    const w = this.schedule;
    const b = this.block;
    for (let i = 0; i < 16; i++) {
      const o = i * 4;
      w[i] = ((b[o]! << 24) | (b[o + 1]! << 16) | (b[o + 2]! << 8) | b[o + 3]!) >>> 0;
    }
    for (let i = 16; i < 64; i++) {
      const w15 = w[i - 15]!;
      const w2 = w[i - 2]!;
      const s0 = (((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3)) >>> 0;
      const s1 = (((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10)) >>> 0;
      w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) >>> 0;
    }

    let a = this.state[0]!;
    let bv = this.state[1]!;
    let c = this.state[2]!;
    let d = this.state[3]!;
    let e = this.state[4]!;
    let f = this.state[5]!;
    let g = this.state[6]!;
    let h = this.state[7]!;

    for (let i = 0; i < 64; i++) {
      const S1 = (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) >>> 0;
      const ch = ((e & f) ^ (~e & g)) >>> 0;
      const temp1 = (h + S1 + ch + SHA256_K[i]! + w[i]!) >>> 0;
      const S0 = (((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) >>> 0;
      const maj = ((a & bv) ^ (a & c) ^ (bv & c)) >>> 0;
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = bv;
      bv = a;
      a = (temp1 + temp2) >>> 0;
    }

    this.state[0] = (this.state[0]! + a) >>> 0;
    this.state[1] = (this.state[1]! + bv) >>> 0;
    this.state[2] = (this.state[2]! + c) >>> 0;
    this.state[3] = (this.state[3]! + d) >>> 0;
    this.state[4] = (this.state[4]! + e) >>> 0;
    this.state[5] = (this.state[5]! + f) >>> 0;
    this.state[6] = (this.state[6]! + g) >>> 0;
    this.state[7] = (this.state[7]! + h) >>> 0;
  }

  update(chunk: Uint8Array): void {
    let offset = 0;
    this.totalBytes += chunk.byteLength;
    while (offset < chunk.byteLength) {
      const copyLen = Math.min(64 - this.blockLen, chunk.byteLength - offset);
      this.block.set(chunk.subarray(offset, offset + copyLen), this.blockLen);
      this.blockLen += copyLen;
      offset += copyLen;
      if (this.blockLen === 64) {
        this.compress();
        this.blockLen = 0;
      }
    }
  }

  digestHex(): string {
    const bitLen = this.totalBytes * 8;
    const highBits = Math.floor(bitLen / 0x100000000);
    const lowBits = bitLen >>> 0;

    this.block[this.blockLen++] = 0x80;
    if (this.blockLen > 56) {
      this.block.fill(0, this.blockLen, 64);
      this.compress();
      this.blockLen = 0;
    }
    this.block.fill(0, this.blockLen, 56);
    const lenView = new DataView(this.block.buffer, this.block.byteOffset, 64);
    lenView.setUint32(56, highBits, false);
    lenView.setUint32(60, lowBits, false);
    this.compress();

    const out = new Uint8Array(32);
    const outView = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) {
      outView.setUint32(i * 4, this.state[i]!, false);
    }
    return bytesToHex(out);
  }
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

/**
 * Constant-time verification of a WebSocket handshake HMAC-SHA256 ticket over
 * `"flowbeam-ws-v1:<tsMs>:<nonceHex>"` via Web Crypto `HMAC` + `timingSafeEqual`.
 */
export async function verifyWsHmacSignatureConstantTime(
  secret: string | null | undefined,
  tsMsStr: string,
  nonceHex: string,
  sigHex: string
): Promise<boolean> {
  if (
    typeof secret !== "string" ||
    secret.length === 0 ||
    secret === "replace-with-32-byte-random-hex" ||
    !/^[a-f0-9]{64}$/i.test(sigHex)
  ) {
    return false;
  }

  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const message = `flowbeam-ws-v1:${tsMsStr}:${nonceHex}`;
  const expectedMac = await crypto.subtle.sign("HMAC", key, encoder.encode(message));

  const providedMac = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    providedMac[i] = Number.parseInt(sigHex.slice(i * 2, i * 2 + 2), 16);
  }

  return crypto.subtle.timingSafeEqual(expectedMac, providedMac);
}

export function isValidAssetId(assetId: unknown): assetId is string {
  return typeof assetId === "string" && ASSET_ID_PATTERN.test(assetId);
}

function toSafeNonNegativeInt(value: unknown, fallback: number | null): number | null {
  if (value === null || value === undefined || value === "" || typeof value === "boolean") {
    return fallback;
  }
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
    tierUpper === "FREE" ||
    tierUpper === "PLUS" ||
    tierUpper === "PRO" ||
    tierUpper === "ULTRA" ||
    tierUpper === "UNKNOWN"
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
  const aiCredits = toSafeNonNegativeInt(flowCreditsRaw.aiCredits, null);

  return {
    protocolVersion: PROTOCOL_VERSION,
    updatedAt: typeof raw.updatedAt === "string" ? raw.updatedAt : new Date().toISOString(),
    accountAlias: safeAlias,
    planTier,
    autonomyMode: raw.autonomyMode === "auto" ? "auto" : "checkpoint",
    flowCredits: {
      remaining: toSafeNonNegativeInt(flowCreditsRaw.remaining, null),
      monthlyAllowance: toSafeNonNegativeInt(flowCreditsRaw.monthlyAllowance, null),
      ...(aiCredits !== null ? { aiCredits } : {}),
      lastJobDelta: Number.isFinite(deltaNum) ? Math.trunc(deltaNum) : 0,
    },
    sessionBudget: {
      spent: toSafeNonNegativeInt(sessionBudgetRaw.spent, 0) ?? 0,
      limit: toSafeNonNegativeInt(sessionBudgetRaw.limit, 0) ?? 0,
      ttlSec: toSafeNonNegativeInt(sessionBudgetRaw.ttlSec, 0) ?? 0,
      ...(sessionBudgetRaw.unexpiring === true ? { unexpiring: true } : {}),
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

  let referenceAssetIds: string[] | undefined;
  if (record.referenceAssetIds !== undefined) {
    if (
      !Array.isArray(record.referenceAssetIds) ||
      record.referenceAssetIds.length < 1 ||
      record.referenceAssetIds.length > MAX_REFERENCE_ASSETS
    ) {
      return {
        ok: false,
        error: `referenceAssetIds must be an array of 1 to ${MAX_REFERENCE_ASSETS} safe alphanumeric identifiers.`,
      };
    }
    referenceAssetIds = [];
    for (const rawRef of record.referenceAssetIds) {
      if (typeof rawRef !== "string") {
        return {
          ok: false,
          error: "Each referenceAssetIds entry must be a safe alphanumeric identifier.",
        };
      }
      const cleanRef = rawRef.trim();
      if (!ASSET_ID_PATTERN.test(cleanRef)) {
        return {
          ok: false,
          error: "Each referenceAssetIds entry must be a safe alphanumeric identifier.",
        };
      }
      referenceAssetIds.push(cleanRef);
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
      ...(referenceAssetIds !== undefined ? { referenceAssetIds } : {}),
    },
  };
}
