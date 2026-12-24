/**
 * FlowBeam Zero-Trust HTTP Client & Telemetry Formatter (Node 22+ built-ins only).
 *
 * Security Invariants:
 *  - Relay bearer tokens are stored in a private field and redacted from all error surfaces.
 *  - Every intent is validated locally via `validateAgentIntent` before crossing the network.
 *  - Binary downloads validate strict alphanumeric `assetId` and stream to disk with SHA-256 verification.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { Readable, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';

import {
  MAX_BURST_10M,
  sanitizeAccountTelemetry,
  validateAgentIntent,
} from './protocol.mjs';

export const ASSET_ID_PATTERN = /^[A-Za-z0-9_-]{3,80}$/;

const LOOPBACK_HOSTNAMES = new Set(['127.0.0.1', 'localhost', '[::1]', '::1']);
const SHA256_HEX_PATTERN = /^[a-f0-9]{64}$/i;

/**
 * Enforces HTTPS for all remote Relay origins while permitting plain HTTP
 * only on loopback hosts (localhost, 127.0.0.1, ::1).
 */
export function isAllowedRelayOriginUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    return false;
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return false;
  }
  if (parsed.protocol === 'https:') {
    return true;
  }
  if (parsed.protocol === 'http:') {
    return LOOPBACK_HOSTNAMES.has(parsed.hostname.toLowerCase());
  }
  return false;
}

const PLACEHOLDER_TOKENS = new Set([
  '',
  'replace-with-scoped-session-token',
  'your-token-here',
]);

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Redacts bearer tokens, FlowBeam session/admin secrets, and caller-provided secret values
 * from arbitrary diagnostic or error strings.
 */
export function redactSecrets(input, extraSecrets = []) {
  let out = String(input ?? '');
  for (const secret of extraSecrets) {
    if (typeof secret === 'string' && secret.trim().length >= 6) {
      out = out.replace(new RegExp(escapeRegExp(secret.trim()), 'g'), '[REDACTED]');
    }
  }
  out = out.replace(/\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi, 'Bearer [REDACTED]');
  out = out.replace(/\bfbm_(?:adm|sess)_[A-Za-z0-9_-]+/g, 'fbm_[REDACTED]');
  return out;
}

export class FlowBeamError extends Error {
  constructor(message, { code = 'FLOWBEAM_ERROR', statusCode = null, secrets = [] } = {}) {
    super(redactSecrets(message, secrets));
    this.name = 'FlowBeamError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

function unwrapTelemetryObject(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return {};
  }
  if (raw.status && typeof raw.status === 'object' && !Array.isArray(raw.status)) {
    return raw.status;
  }
  if (raw.telemetry && typeof raw.telemetry === 'object' && !Array.isArray(raw.telemetry)) {
    return raw.telemetry;
  }
  if (raw._telemetry && typeof raw._telemetry === 'object' && !Array.isArray(raw._telemetry)) {
    return raw._telemetry;
  }
  return raw;
}

/**
 * Formats a PII-sanitized status snapshot into a crisp 1-line summary:
 * `FlowBeam [ALIAS · TIER]: <remaining> cr left | Session: <spent>/<limit> cr | Burst 10m: <n>/5 | Tab: <state>`
 */
export function formatStatusBanner(status) {
  const s = sanitizeAccountTelemetry(unwrapTelemetryObject(status));
  const remaining = s.flowCredits?.remaining === null || s.flowCredits?.remaining === undefined
    ? '?'
    : String(s.flowCredits.remaining);
  const spent = s.sessionBudget?.spent ?? 0;
  const limit = s.sessionBudget?.limit ?? 0;
  const burstCount = s.health?.burst10mCount ?? 0;
  const burstMax = s.health?.burst10mMax ?? MAX_BURST_10M;
  const tabState = s.health?.tabState ?? 'offline';

  return `FlowBeam [${s.accountAlias} · ${s.planTier}]: ${remaining} cr left | Session: ${spent}/${limit} cr | Burst 10m: ${burstCount}/${burstMax} | Tab: ${tabState}`;
}

/**
 * Lists live 0-credit model names reported by the Google Flow UI, if any.
 */
export function getZeroCreditModels(status) {
  const s = sanitizeAccountTelemetry(unwrapTelemetryObject(status));
  return Object.entries(s.modelsLive || {})
    .filter(([, credits]) => credits === 0)
    .map(([name]) => name);
}

export class FlowBeamClient {
  #relayToken;
  #fetchImpl;

  constructor(options = {}) {
    const env = options.env ?? process.env;
    const rawUrl = String(options.relayUrl ?? options.url ?? env.FLOWBEAM_RELAY_URL ?? '').trim();
    const rawToken = String(
      options.relayToken ?? options.token ?? env.FLOWBEAM_RELAY_TOKEN ?? ''
    ).trim();
    const rawAlias = String(options.accountAlias ?? env.FLOWBEAM_ACCOUNT_ALIAS ?? '').trim();

    this.relayUrl = rawUrl.replace(/\/+$/, '');
    this.#relayToken = rawToken;
    this.accountAlias = rawAlias;
    this.timeoutMs = Number.isFinite(Number(options.timeoutMs)) && Number(options.timeoutMs) > 0
      ? Number(options.timeoutMs)
      : 60_000;
    this.#fetchImpl = options.fetch ?? globalThis.fetch;
  }

  isConfigured() {
    return Boolean(this.relayUrl && this.#relayToken && !PLACEHOLDER_TOKENS.has(this.#relayToken));
  }

  #redact(msg) {
    return redactSecrets(msg, [this.#relayToken]);
  }

  #buildSignal(timeoutMs, externalSignal) {
    const effectiveTimeout = Number.isFinite(Number(timeoutMs)) && Number(timeoutMs) > 0
      ? Number(timeoutMs)
      : this.timeoutMs;
    const timeoutSignal = AbortSignal.timeout(effectiveTimeout);
    return externalSignal ? AbortSignal.any([externalSignal, timeoutSignal]) : timeoutSignal;
  }

  #assertConfigured() {
    if (!this.relayUrl) {
      throw new FlowBeamError(
        'FLOWBEAM_RELAY_URL is not configured. Run "flowbeam init" or set FLOWBEAM_RELAY_URL.',
        { code: 'MISSING_RELAY_URL' }
      );
    }
    let parsed;
    try {
      parsed = new URL(this.relayUrl);
    } catch {
      throw new FlowBeamError('FLOWBEAM_RELAY_URL must be a valid http:// or https:// URL.', {
        code: 'INVALID_RELAY_URL',
      });
    }
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      throw new FlowBeamError('FLOWBEAM_RELAY_URL protocol must be https: or http:.', {
        code: 'INVALID_RELAY_URL',
      });
    }
    if (!isAllowedRelayOriginUrl(this.relayUrl)) {
      throw new FlowBeamError(
        'FLOWBEAM_RELAY_URL must use https:// for non-loopback hosts (http:// is allowed only for localhost, 127.0.0.1, or ::1).',
        { code: 'INSECURE_RELAY_URL' }
      );
    }
    if (!this.#relayToken || PLACEHOLDER_TOKENS.has(this.#relayToken)) {
      throw new FlowBeamError(
        'FLOWBEAM_RELAY_TOKEN is missing or still set to placeholder. Mint a scoped session token in the FlowBeam extension.',
        { code: 'MISSING_RELAY_TOKEN' }
      );
    }
  }

  #buildHeaders(extra = {}) {
    const headers = {
      Authorization: `Bearer ${this.#relayToken}`,
      'User-Agent': 'flowbeam-client/0.1.0',
      ...extra,
    };
    if (this.accountAlias) {
      headers['X-FlowBeam-Account-Alias'] = this.accountAlias;
    }
    return headers;
  }

  async #requestJson(pathname, { method = 'GET', body, timeoutMs, relayTimeoutMs, signal } = {}) {
    this.#assertConfigured();
    const targetUrl = `${this.relayUrl}${pathname}`;
    const headers = this.#buildHeaders({
      Accept: 'application/json',
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      ...(Number.isFinite(Number(relayTimeoutMs)) && Number(relayTimeoutMs) > 0
        ? { 'X-FlowBeam-Timeout-Ms': String(Math.floor(Number(relayTimeoutMs))) }
        : {}),
    });

    let res;
    try {
      res = await this.#fetchImpl(targetUrl, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: this.#buildSignal(timeoutMs, signal),
      });
    } catch (err) {
      throw new FlowBeamError(
        `Relay request failed (${method} ${pathname}): ${err?.message || 'network error'}`,
        { code: 'NETWORK_ERROR', secrets: [this.#relayToken] }
      );
    }

    const rawText = await res.text();
    let parsed = null;
    if (rawText) {
      try {
        parsed = JSON.parse(rawText);
      } catch {
        parsed = null;
      }
    }

    if (!res.ok || (parsed && parsed.ok === false)) {
      const detail = parsed?.error || parsed?.message || rawText.slice(0, 240) || `HTTP ${res.status}`;
      throw new FlowBeamError(
        `Relay returned ${res.status} on ${method} ${pathname}: ${detail}`,
        {
          code: parsed?.code || `HTTP_${res.status}`,
          statusCode: res.status,
          secrets: [this.#relayToken],
        }
      );
    }

    return parsed ?? {};
  }

  /**
   * Fetches live PII-masked Google Flow credit telemetry & session budget from `GET /v1/status`.
   */
  async getStatus(opts = {}) {
    const data = await this.#requestJson('/v1/status', {
      method: 'GET',
      timeoutMs: opts.timeoutMs,
      signal: opts.signal,
    });
    const unwrapped = unwrapTelemetryObject(data);
    const merged = (!unwrapped.accountAlias && this.accountAlias)
      ? { ...unwrapped, accountAlias: this.accountAlias }
      : unwrapped;
    return sanitizeAccountTelemetry(merged);
  }

  /**
   * Validates a typed intent locally with `validateAgentIntent` and dispatches `POST /v1/intents`.
   */
  async sendIntent(intent, opts = {}) {
    const check = validateAgentIntent(intent);
    if (!check.ok) {
      throw new FlowBeamError(check.error, {
        code: 'INVALID_INTENT',
        statusCode: 400,
        secrets: [this.#relayToken],
      });
    }

    const defaultIntentTimeoutMs =
      check.intent.action === 'flow_generate'
        ? 240_000
        : check.intent.action === 'flow_download_asset'
          ? 120_000
          : check.intent.action === 'flow_quote'
            ? 90_000
            : undefined;
    const effectiveTimeoutMs = opts.timeoutMs ?? defaultIntentTimeoutMs;

    const response = await this.#requestJson('/v1/intents', {
      method: 'POST',
      body: check.intent,
      timeoutMs: effectiveTimeoutMs,
      relayTimeoutMs: effectiveTimeoutMs,
      signal: opts.signal,
    });

    if (response && typeof response === 'object' && response._telemetry) {
      return {
        ...response,
        _telemetry: sanitizeAccountTelemetry(response._telemetry),
      };
    }
    return response;
  }

  /**
   * Pre-quotes credit cost and model readiness without generating media.
   */
  async quote(params = {}, opts = {}) {
    if (!params || typeof params !== 'object' || Array.isArray(params)) {
      throw new FlowBeamError('quote params must be an object.', {
        code: 'INVALID_INTENT',
        statusCode: 400,
      });
    }
    const payload = { ...params, action: 'flow_quote' };
    if (payload.mediaType === undefined && payload.type !== undefined) {
      payload.mediaType = payload.type;
      delete payload.type;
    }
    return this.sendIntent(payload, opts);
  }

  /**
   * Dispatches a budgeted image or video generation intent to Google Flow.
   */
  async generate(params = {}, opts = {}) {
    if (!params || typeof params !== 'object' || Array.isArray(params)) {
      throw new FlowBeamError('generate params must be an object.', {
        code: 'INVALID_INTENT',
        statusCode: 400,
      });
    }
    const payload = { ...params, action: 'flow_generate' };
    if (payload.mediaType === undefined && payload.type !== undefined) {
      payload.mediaType = payload.type;
      delete payload.type;
    }
    return this.sendIntent(payload, opts);
  }

  /**
   * Lists recent generated media assets in the active Google Flow project.
   */
  async listAssets(limit = 20, opts = {}) {
    const resolvedLimit = typeof limit === 'object' && limit !== null ? limit.limit : limit;
    const payload = {
      action: 'flow_list_assets',
      ...(resolvedLimit !== undefined ? { limit: resolvedLimit } : {}),
    };
    return this.sendIntent(payload, opts);
  }

  /**
   * Triggers export (`flow_download_asset` intent) and streams `GET /v1/assets/:assetId`
   * directly to `outputPath` via `node:stream/promises` `pipeline` while computing SHA-256.
   */
  async downloadAsset(
    { assetId, exportTier = '1080p_upscaled', allowPaid4k = false, outputPath } = {},
    opts = {}
  ) {
    const cleanAssetId = String(assetId ?? '').trim();
    if (!ASSET_ID_PATTERN.test(cleanAssetId)) {
      throw new FlowBeamError(
        'Invalid assetId: must match /^[A-Za-z0-9_-]{3,80}$/ (alphanumeric, underscore, or hyphen).',
        { code: 'INVALID_ASSET_ID', statusCode: 400 }
      );
    }

    const cleanOutputPath = typeof outputPath === 'string' ? outputPath.trim() : '';
    if (!cleanOutputPath) {
      throw new FlowBeamError('outputPath is required when downloading an asset.', {
        code: 'INVALID_OUTPUT_PATH',
        statusCode: 400,
      });
    }

    const intentResult = await this.sendIntent(
      {
        action: 'flow_download_asset',
        assetId: cleanAssetId,
        exportTier,
        allowPaid4k: Boolean(allowPaid4k),
      },
      opts
    );

    this.#assertConfigured();
    const assetPath = `/v1/assets/${encodeURIComponent(cleanAssetId)}`;
    let res;
    try {
      res = await this.#fetchImpl(`${this.relayUrl}${assetPath}`, {
        method: 'GET',
        headers: this.#buildHeaders({ Accept: '*/*' }),
        signal: this.#buildSignal(opts.timeoutMs, opts.signal),
      });
    } catch (err) {
      throw new FlowBeamError(
        `Asset stream request failed (GET ${assetPath}): ${err?.message || 'network error'}`,
        { code: 'NETWORK_ERROR', secrets: [this.#relayToken] }
      );
    }

    if (!res.ok || !res.body) {
      const errBody = res.body ? (await res.text().catch(() => '')).slice(0, 200) : '';
      throw new FlowBeamError(
        `Asset download failed with HTTP ${res.status} on GET ${assetPath}${errBody ? `: ${errBody}` : ''}`,
        { code: `HTTP_${res.status}`, statusCode: res.status, secrets: [this.#relayToken] }
      );
    }

    const resolvedOut = path.resolve(cleanOutputPath);
    fs.mkdirSync(path.dirname(resolvedOut), { recursive: true });
    const tempOut = `${resolvedOut}.part-${process.pid}-${Date.now()}`;

    const hash = crypto.createHash('sha256');
    let bytesWritten = 0;

    const meterStream = new Transform({
      transform(chunk, _encoding, callback) {
        hash.update(chunk);
        bytesWritten += chunk.length;
        callback(null, chunk);
      },
    });

    const headerSha256 = String(res.headers.get('x-flowbeam-sha256') ?? '').trim();
    const intentSha256 = typeof intentResult?.sha256 === 'string' ? intentResult.sha256.trim() : '';
    const expectedSha256 = SHA256_HEX_PATTERN.test(headerSha256)
      ? headerSha256.toLowerCase()
      : SHA256_HEX_PATTERN.test(intentSha256)
        ? intentSha256.toLowerCase()
        : null;

    let downloadedSha256;
    try {
      await pipeline(Readable.fromWeb(res.body), meterStream, fs.createWriteStream(tempOut));
      downloadedSha256 = hash.digest('hex').toLowerCase();
      if (expectedSha256 && downloadedSha256 !== expectedSha256) {
        throw new FlowBeamError(
          `Asset SHA-256 integrity mismatch for "${cleanAssetId}": expected ${expectedSha256}, received ${downloadedSha256}.`,
          { code: 'INTEGRITY_MISMATCH', secrets: [this.#relayToken] }
        );
      }
      fs.renameSync(tempOut, resolvedOut);
    } catch (err) {
      try {
        if (fs.existsSync(tempOut)) fs.unlinkSync(tempOut);
      } catch {
        // Ignore cleanup failure.
      }
      if (err instanceof FlowBeamError) {
        throw err;
      }
      throw new FlowBeamError(
        this.#redact(`Failed streaming asset "${cleanAssetId}" to disk: ${err?.message || 'stream error'}`),
        { code: 'STREAM_ERROR', secrets: [this.#relayToken] }
      );
    }

    return {
      ok: true,
      assetId: cleanAssetId,
      exportTier,
      allowPaid4k: Boolean(allowPaid4k),
      outputPath: resolvedOut,
      bytes: bytesWritten,
      sha256: downloadedSha256,
      contentType: res.headers.get('content-type') || 'application/octet-stream',
      intentResult,
      _telemetry: intentResult?._telemetry ?? null,
    };
  }
}
