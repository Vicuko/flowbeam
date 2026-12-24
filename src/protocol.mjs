/**
 * Shared Zero-Trust Typed Intent Protocol, Budget Guards & Crypto Helpers for FlowBeam.
 *
 * Security Invariants:
 *  - Only strict allowlisted typed intents may cross the relay boundary (never raw JS/DOM selectors).
 *  - Every generation intent requires an explicit finite integer `maxCredits` ceiling.
 *  - Account status telemetry strips any raw email/PII before leaving the browser extension.
 *  - Token generation uses Web Crypto CSPRNG (`crypto.getRandomValues`) and SHA-256 hashing.
 */

export const PROTOCOL_VERSION = '1.0.0';

export const ALLOWED_INTENT_ACTIONS = Object.freeze([
  'flow_status',
  'flow_quote',
  'flow_generate',
  'flow_list_assets',
  'flow_download_asset',
]);

export const ALLOWED_MEDIA_TYPES = Object.freeze(['image', 'video']);

export const ALLOWED_EXPORT_TIERS = Object.freeze([
  '270p_gif',
  '720p_original',
  '1080p_upscaled',
  '4k_upscaled_paid',
]);

export const ALLOWED_ASPECT_RATIOS = Object.freeze(['9:16', '16:9', '1:1', '4:5']);

export const DEFAULT_JITTER_RANGE_MS = Object.freeze({ minMs: 15_000, maxMs: 35_000 });
export const MAX_BURST_10M = 5;
export const MAX_CONSECUTIVE_403_STRIKES = 2;
export const MAX_PROMPT_LENGTH = 4_000;
export const MAX_REFERENCE_ASSETS = 3;
export const MAX_SESSION_TTL_SEC = 31_536_000; // 365d max custom TTL (0 = unexpiring)
export const DEFAULT_SESSION_TTL_SEC = 14_400; // 4h default

/**
 * Generates a cryptographically strong prefixed token (`fbm_adm_...` or `fbm_sess_...`)
 * using Web Crypto CSPRNG (works identically in Node 22+, Cloudflare Workers, and Chrome MV3).
 */
export function generateSecureToken(prefix = 'fbm_sess', byteLength = 24) {
  if (!['fbm_adm', 'fbm_sess'].includes(prefix)) {
    throw new Error(`Invalid token prefix: ${prefix}`);
  }
  const bytes = new Uint8Array(byteLength);
  globalThis.crypto.getRandomValues(bytes);
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `${prefix}_${hex}`;
}

/**
 * Computes lowercase hex SHA-256 digest of a UTF-8 string via Web Crypto.
 * Relay stores ONLY SHA-256 hashes of session tokens in SQLite, never raw bearer tokens.
 */
export async function sha256Hex(input) {
  const encoded = new TextEncoder().encode(String(input ?? ''));
  const digest = await globalThis.crypto.subtle.digest('SHA-256', encoded);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Constant-time secret verification by comparing fixed-length SHA-256 digests.
 * Prevents length and timing side-channels across Cloudflare Workers and Node 22+.
 */
export async function verifySecretConstantTime(provided, expected) {
  if (typeof provided !== 'string' || typeof expected !== 'string' || !provided || !expected) {
    return false;
  }
  const enc = new TextEncoder();
  const [aBuf, bBuf] = await Promise.all([
    globalThis.crypto.subtle.digest('SHA-256', enc.encode(provided)),
    globalThis.crypto.subtle.digest('SHA-256', enc.encode(expected)),
  ]);

  if (typeof globalThis.crypto.subtle.timingSafeEqual === 'function') {
    return globalThis.crypto.subtle.timingSafeEqual(aBuf, bBuf);
  }

  const a = new Uint8Array(aBuf);
  const b = new Uint8Array(bBuf);
  let diff = a.length ^ b.length;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ (b[i] ?? 0);
  }
  return diff === 0;
}

/**
 * Sanitizes account status telemetry so raw email addresses, cookies, or tokens
 * can NEVER be serialized into a status snapshot.
 */
export function sanitizeAccountTelemetry(raw = {}) {
  const aliasRaw = String(raw.accountAlias ?? 'FLOW-USER').trim();
  // Strip anything resembling an email address down to an opaque alias.
  const safeAlias = aliasRaw.includes('@')
    ? `ACCT-${aliasRaw.split('@')[0].slice(0, 3).toUpperCase()}`
    : aliasRaw.replace(/[^A-Za-z0-9_-]/g, '').slice(0, 24) || 'FLOW-USER';

  const tier = ['FREE', 'PLUS', 'PRO', 'ULTRA', 'UNKNOWN'].includes(
    String(raw.planTier || '').toUpperCase()
  )
    ? String(raw.planTier).toUpperCase()
    : 'UNKNOWN';

  const toSafeInt = (v, fallback = null) => {
    if (v === null || v === undefined || v === '' || typeof v === 'boolean') {
      return fallback;
    }
    const n = Number(v);
    return Number.isFinite(n) && n >= 0 ? Math.floor(n) : fallback;
  };

  const modelsLive = {};
  if (raw.modelsLive && typeof raw.modelsLive === 'object' && !Array.isArray(raw.modelsLive)) {
    for (const [modelName, creditCost] of Object.entries(raw.modelsLive)) {
      const cleanName = String(modelName).replace(/[^\w\s.[\]()/-]/g, '').trim().slice(0, 64);
      const cleanCost = toSafeInt(creditCost, null);
      if (cleanName && cleanCost !== null) {
        modelsLive[cleanName] = cleanCost;
      }
    }
  }

  const aiCredits = toSafeInt(raw.flowCredits?.aiCredits, null);

  return {
    protocolVersion: PROTOCOL_VERSION,
    updatedAt: typeof raw.updatedAt === 'string' ? raw.updatedAt : new Date().toISOString(),
    accountAlias: safeAlias,
    planTier: tier,
    autonomyMode: raw.autonomyMode === 'auto' ? 'auto' : 'checkpoint',
    flowCredits: {
      remaining: toSafeInt(raw.flowCredits?.remaining, null),
      monthlyAllowance: toSafeInt(raw.flowCredits?.monthlyAllowance, null),
      ...(aiCredits !== null ? { aiCredits } : {}),
      lastJobDelta: Number.isFinite(Number(raw.flowCredits?.lastJobDelta))
        ? Math.trunc(Number(raw.flowCredits.lastJobDelta))
        : 0,
    },
    sessionBudget: {
      spent: toSafeInt(raw.sessionBudget?.spent, 0),
      limit: toSafeInt(raw.sessionBudget?.limit, 0),
      ttlSec: toSafeInt(raw.sessionBudget?.ttlSec, 0),
      ...(raw.sessionBudget?.unexpiring === true ? { unexpiring: true } : {}),
    },
    dailyBudget: {
      spent: toSafeInt(raw.dailyBudget?.spent, 0),
      limit: toSafeInt(raw.dailyBudget?.limit, 500),
    },
    modelsLive,
    health: {
      tabState: ['connected', 'offline', 'login_required', 'captcha_paused', 'circuit_open'].includes(
        raw.health?.tabState
      )
        ? raw.health.tabState
        : 'offline',
      burst10mCount: toSafeInt(raw.health?.burst10mCount, 0),
      burst10mMax: MAX_BURST_10M,
      strikes403: toSafeInt(raw.health?.strikes403, 0),
      maxStrikes403: MAX_CONSECUTIVE_403_STRIKES,
    },
  };
}

/**
 * Strictly validates an incoming agent RPC intent before queueing or forwarding to Chrome.
 */
export function validateAgentIntent(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return { ok: false, error: 'Intent payload must be a JSON object.' };
  }

  const action = String(payload.action || '').trim();
  if (!ALLOWED_INTENT_ACTIONS.includes(action)) {
    return { ok: false, error: `Unsupported intent action "${action}".` };
  }

  // Explicitly block any field attempting to smuggle executable code or selectors.
  for (const forbiddenKey of ['script', 'eval', 'code', 'selector', 'xpath', 'cookies', 'url']) {
    if (Object.hasOwn(payload, forbiddenKey)) {
      return { ok: false, error: `Forbidden field "${forbiddenKey}" rejected by zero-trust schema.` };
    }
  }

  if (action === 'flow_status') {
    return { ok: true, intent: { action } };
  }

  if (action === 'flow_list_assets') {
    const limit = payload.limit === undefined ? 20 : Number(payload.limit);
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) {
      return { ok: false, error: 'limit must be an integer between 1 and 100.' };
    }
    return { ok: true, intent: { action, limit } };
  }

  if (action === 'flow_download_asset') {
    const assetId = String(payload.assetId || '').trim();
    if (!/^[A-Za-z0-9_-]{3,80}$/.test(assetId)) {
      return { ok: false, error: 'assetId must be an alphanumeric identifier (no paths allowed).' };
    }
    const exportTier = payload.exportTier ? String(payload.exportTier) : '1080p_upscaled';
    if (!ALLOWED_EXPORT_TIERS.includes(exportTier)) {
      return { ok: false, error: `Invalid exportTier "${exportTier}".` };
    }
    const allowPaid4k = Boolean(payload.allowPaid4k);
    if (exportTier === '4k_upscaled_paid' && !allowPaid4k) {
      return {
        ok: false,
        error: '4k_upscaled_paid costs 50 Flow credits; pass allowPaid4k: true explicitly after confirmation.',
      };
    }
    return { ok: true, intent: { action, assetId, exportTier, allowPaid4k } };
  }

  // flow_quote or flow_generate
  const mediaType = String(payload.mediaType || '').trim();
  if (!ALLOWED_MEDIA_TYPES.includes(mediaType)) {
    return { ok: false, error: 'mediaType must be "image" or "video".' };
  }

  const prompt = String(payload.prompt || '').trim();
  if (!prompt || prompt.length > MAX_PROMPT_LENGTH) {
    return { ok: false, error: `prompt is required and must be <= ${MAX_PROMPT_LENGTH} characters.` };
  }

  const model = String(payload.model || (mediaType === 'image' ? 'Nano Banana 2.1' : 'Veo 3.1 - Lite')).trim();
  if (model.length < 2 || model.length > 64 || /[<>`$]/.test(model)) {
    return { ok: false, error: 'Invalid model identifier.' };
  }

  const maxCredits = Number(payload.maxCredits);
  if (!Number.isInteger(maxCredits) || maxCredits < 0 || maxCredits > 500) {
    return { ok: false, error: 'maxCredits is mandatory and must be an integer between 0 and 500.' };
  }

  let aspectRatio;
  if (payload.aspectRatio !== undefined) {
    aspectRatio = String(payload.aspectRatio);
    if (!ALLOWED_ASPECT_RATIOS.includes(aspectRatio)) {
      return { ok: false, error: `aspectRatio must be one of ${ALLOWED_ASPECT_RATIOS.join(', ')}.` };
    }
  }

  let durationSec;
  if (payload.durationSec !== undefined) {
    durationSec = Number(payload.durationSec);
    if (!Number.isInteger(durationSec) || durationSec < 3 || durationSec > 15) {
      return { ok: false, error: 'durationSec must be an integer between 3 and 15 seconds.' };
    }
  }

  let startFrameAssetId;
  if (payload.startFrameAssetId !== undefined) {
    startFrameAssetId = String(payload.startFrameAssetId).trim();
    if (!/^[A-Za-z0-9_-]{3,80}$/.test(startFrameAssetId)) {
      return { ok: false, error: 'startFrameAssetId must be a safe alphanumeric identifier.' };
    }
  }

  let referenceAssetIds;
  if (payload.referenceAssetIds !== undefined) {
    if (
      !Array.isArray(payload.referenceAssetIds) ||
      payload.referenceAssetIds.length < 1 ||
      payload.referenceAssetIds.length > MAX_REFERENCE_ASSETS
    ) {
      return {
        ok: false,
        error: `referenceAssetIds must be an array of 1 to ${MAX_REFERENCE_ASSETS} safe alphanumeric identifiers.`,
      };
    }
    referenceAssetIds = [];
    for (const rawRef of payload.referenceAssetIds) {
      if (typeof rawRef !== 'string') {
        return {
          ok: false,
          error: 'Each referenceAssetIds entry must be a safe alphanumeric identifier.',
        };
      }
      const cleanRef = rawRef.trim();
      if (!/^[A-Za-z0-9_-]{3,80}$/.test(cleanRef)) {
        return {
          ok: false,
          error: 'Each referenceAssetIds entry must be a safe alphanumeric identifier.',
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
      ...(aspectRatio ? { aspectRatio } : {}),
      ...(durationSec ? { durationSec } : {}),
      ...(startFrameAssetId ? { startFrameAssetId } : {}),
      ...(referenceAssetIds ? { referenceAssetIds } : {}),
    },
  };
}

/**
 * Computes an unbiased random jitter delay in [minMs, maxMs] using Web Crypto CSPRNG.
 */
export function computeHumanJitterMs(
  minMs = DEFAULT_JITTER_RANGE_MS.minMs,
  maxMs = DEFAULT_JITTER_RANGE_MS.maxMs
) {
  if (maxMs <= minMs) return minMs;
  const span = maxMs - minMs + 1;
  const buf = new Uint32Array(1);
  globalThis.crypto.getRandomValues(buf);
  return minMs + (buf[0] % span);
}
