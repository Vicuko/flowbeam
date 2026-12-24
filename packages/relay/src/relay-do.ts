import { DurableObject } from "cloudflare:workers";
import {
  ALLOWED_ASPECT_RATIOS,
  ALLOWED_EXPORT_TIERS,
  ALLOWED_INTENT_ACTIONS,
  ALLOWED_MEDIA_TYPES,
  AccountTelemetry,
  DEFAULT_MAX_SESSION_CREDITS,
  DEFAULT_SESSION_TTL_SEC,
  MAX_PROMPT_LENGTH,
  MAX_REFERENCE_ASSETS,
  MAX_SESSION_TTL_SEC,
  MCP_PROTOCOL_VERSION,
  PAID_4K_EXPORT_CREDITS,
  RELAY_SERVICE_NAME,
  RELAY_VERSION,
  ValidatedIntent,
  IncrementalSha256,
  bytesToHex,
  generateJobId,
  generateSecureToken,
  isValidAssetId,
  sanitizeAccountTelemetry,
  sha256Hex,
  validateAgentIntent,
  verifySecretConstantTime,
  verifyWsHmacSignatureConstantTime,
} from "./protocol";

export interface Env {
  RELAY_DO: DurableObjectNamespace<FlowBeamRelayDO>;
  ADMIN_PAIRING_SECRET: string;
  ALLOWED_EXTENSION_IDS?: string;
}

type SessionRow = {
  token_hash: string;
  token_preview?: string;
  account_alias: string;
  max_credits: number;
  spent_credits: number;
  created_at_ms: number;
  expires_at_ms: number;
  revoked: number;
};

type TelemetryCacheRow = {
  cache_key: string;
  payload_json: string;
  updated_at_ms: number;
};

type PendingJobRow = {
  job_id: string;
  token_hash: string;
  action: string;
  intent_json: string;
  reserved_credits: number;
  status: string;
  created_at_ms: number;
  expires_at_ms: number;
};

type ReservedSumRow = {
  total_reserved: number | null;
  active_count: number | null;
};

type AuthFailureRow = {
  fail_count: number;
};

type NonceRow = {
  nonce: string;
};

type EphemeralAssetRow = {
  asset_id: string;
  content_type: string;
  byte_length: number;
  chunk_count: number;
  sha256_hex: string;
  created_at_ms: number;
  expires_at_ms: number;
};

type AssetChunkRow = {
  chunk_blob: ArrayBuffer;
};

type NextExpiryRow = {
  next_ms: number | null;
};

interface JobWaiterOutcome {
  ok: boolean;
  result?: unknown;
  error?: string;
  creditsCharged: number;
}

interface JobWaiter {
  resolve: (outcome: JobWaiterOutcome) => void;
  timer: ReturnType<typeof setTimeout>;
}

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: unknown;
}

interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

const EXTENSION_WS_TAG = "flowbeam-extension";
const TELEMETRY_CACHE_KEY = "latest";
const ASSET_CHUNK_BYTES = 256 * 1024;
const MAX_ASSET_BYTES = 50 * 1024 * 1024;
const DEFAULT_ASSET_TTL_MS = 15 * 60 * 1000;
const MAX_ASSET_TTL_MS = 60 * 60 * 1000;
const DEFAULT_JOB_TIMEOUT_MS = 120_000;
const MIN_JOB_TIMEOUT_MS = 1_000;
const MAX_JOB_TIMEOUT_MS = 240_000;
const MAX_JSON_BODY_BYTES = 65_536;
const MAX_WS_FRAME_BYTES = 1_048_576;
const EXTENSION_ORIGIN_PATTERN = /^chrome-extension:\/\/([a-p]{32})$/;
const EXTENSION_ID_PATTERN = /^[a-p]{32}$/;
const WS_HMAC_MAX_SKEW_MS = 300_000;
const WS_NONCE_TTL_MS = 600_000;
const AUTH_FAILURE_LIMIT_PER_MIN = 10;
const AUTH_FAILURE_RETENTION_MIN = 5;
const MAX_JSONRPC_BATCH = 20;
const MAX_CONCURRENT_JOBS = 8;

const MCP_TOOLS = [
  {
    name: "flow_status",
    description:
      "Read cached (<20 ms) zero-PII Google Flow account credit telemetry, active model costs, session budget, and tab circuit-breaker health (0 credits).",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "flow_quote",
    description:
      "Run a 0-credit Manual Mode quote in Google Flow to verify exact credit cost before generating media.",
    inputSchema: {
      type: "object",
      properties: {
        mediaType: { type: "string", enum: [...ALLOWED_MEDIA_TYPES] },
        prompt: { type: "string", minLength: 1, maxLength: MAX_PROMPT_LENGTH },
        model: { type: "string", minLength: 2, maxLength: 64 },
        maxCredits: { type: "integer", minimum: 0, maximum: 500 },
        aspectRatio: { type: "string", enum: [...ALLOWED_ASPECT_RATIOS] },
        durationSec: { type: "integer", minimum: 3, maximum: 15 },
        startFrameAssetId: { type: "string", pattern: "^[A-Za-z0-9_-]{3,80}$" },
        referenceAssetIds: {
          type: "array",
          minItems: 1,
          maxItems: MAX_REFERENCE_ASSETS,
          items: { type: "string", pattern: "^[A-Za-z0-9_-]{3,80}$" },
        },
      },
      required: ["mediaType", "prompt", "maxCredits"],
      additionalProperties: false,
    },
  },
  {
    name: "flow_generate",
    description:
      "Execute a budget-guarded image or video generation intent in Google Flow respecting maxCredits, human jitter, and Checkpoint/Auto mode.",
    inputSchema: {
      type: "object",
      properties: {
        mediaType: { type: "string", enum: [...ALLOWED_MEDIA_TYPES] },
        prompt: { type: "string", minLength: 1, maxLength: MAX_PROMPT_LENGTH },
        model: { type: "string", minLength: 2, maxLength: 64 },
        maxCredits: { type: "integer", minimum: 0, maximum: 500 },
        aspectRatio: { type: "string", enum: [...ALLOWED_ASPECT_RATIOS] },
        durationSec: { type: "integer", minimum: 3, maximum: 15 },
        startFrameAssetId: { type: "string", pattern: "^[A-Za-z0-9_-]{3,80}$" },
        referenceAssetIds: {
          type: "array",
          minItems: 1,
          maxItems: MAX_REFERENCE_ASSETS,
          items: { type: "string", pattern: "^[A-Za-z0-9_-]{3,80}$" },
        },
      },
      required: ["mediaType", "prompt", "maxCredits"],
      additionalProperties: false,
    },
  },
  {
    name: "flow_list_assets",
    description:
      "List recent generated media assets available in the connected Google Flow workspace (0 credits).",
    inputSchema: {
      type: "object",
      properties: {
        limit: { type: "integer", minimum: 1, maximum: 100, default: 20 },
      },
      additionalProperties: false,
    },
  },
  {
    name: "flow_download_asset",
    description:
      "Export a Google Flow asset into the relay ephemeral binary stream cache (1080p_upscaled 0-credit default; 4k_upscaled_paid requires allowPaid4k: true).",
    inputSchema: {
      type: "object",
      properties: {
        assetId: { type: "string", pattern: "^[A-Za-z0-9_-]{3,80}$" },
        exportTier: {
          type: "string",
          enum: [...ALLOWED_EXPORT_TIERS],
          default: "1080p_upscaled",
        },
        allowPaid4k: { type: "boolean", default: false },
      },
      required: ["assetId"],
      additionalProperties: false,
    },
  },
] as const;

const MCP_RESOURCES = [
  {
    uri: "flow://account/status",
    name: "Google Flow Live Account & Credit Telemetry",
    description:
      "Zero-PII snapshot of remaining Flow credits, session credit budget, active model costs, and tab circuit-breaker health.",
    mimeType: "application/json",
  },
] as const;

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

export function isAllowedExtensionOrigin(origin: string | null, env?: Env): boolean {
  if (!origin) return false;
  const match = EXTENSION_ORIGIN_PATTERN.exec(origin);
  if (!match) return false;
  const extId = match[1];
  if (!extId) return false;

  const rawAllowed = env?.ALLOWED_EXTENSION_IDS;
  if (typeof rawAllowed === "string" && rawAllowed.trim().length > 0) {
    const allowedSet = new Set(
      rawAllowed
        .split(",")
        .map((part) => part.trim())
        .filter((id) => EXTENSION_ID_PATTERN.test(id))
    );
    return allowedSet.has(extId);
  }
  return true;
}

export function buildCorsHeaders(request: Request, env?: Env): Headers {
  const headers = new Headers({
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer",
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "Vary": "Origin",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
  });
  const origin = request.headers.get("Origin");
  if (origin && isAllowedExtensionOrigin(origin, env)) {
    headers.set("Access-Control-Allow-Origin", origin);
    headers.set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS");
    headers.set(
      "Access-Control-Allow-Headers",
      "Authorization, Content-Type, X-FlowBeam-Admin-Secret, X-FlowBeam-Account-Alias, X-FlowBeam-Sha256, X-FlowBeam-Source-Url, X-FlowBeam-Timeout-Ms, MCP-Protocol-Version"
    );
  }
  return headers;
}

export function jsonResponse(
  request: Request,
  body: unknown,
  status = 200,
  extraHeaders?: Record<string, string>,
  env?: Env
): Response {
  const headers = buildCorsHeaders(request, env);
  headers.set("Content-Type", "application/json; charset=utf-8");
  if (extraHeaders) {
    for (const [key, val] of Object.entries(extraHeaders)) {
      headers.set(key, val);
    }
  }
  return new Response(JSON.stringify(body), { status, headers });
}

export function extractBearerToken(request: Request): string | null {
  const auth = request.headers.get("Authorization");
  if (!auth) return null;
  const match = /^Bearer\s+(\S+)$/i.exec(auth.trim());
  return match?.[1] ?? null;
}

export interface WsHmacTicket {
  tsMsStr: string;
  tsMs: number;
  nonceHex: string;
  sigHex: string;
}

export interface AdminAuthCandidate {
  secret: string | null;
  hmacTicket: WsHmacTicket | null;
  sawHmacTicket: boolean;
  echoSubprotocol: string | null;
}

export function extractAdminCandidate(
  request: Request,
  allowWebSocketProtocols = false
): AdminAuthCandidate {
  let echoSubprotocol: string | null = null;
  let protocolSecret: string | null = null;
  let hmacTicket: WsHmacTicket | null = null;
  let sawHmacTicket = false;

  if (allowWebSocketProtocols) {
    const rawProtocols = request.headers.get("Sec-WebSocket-Protocol");
    if (rawProtocols) {
      for (const rawPart of rawProtocols.split(",")) {
        const part = rawPart.trim();
        if (part === "flowbeam-v1" || part === "flowbeam") {
          echoSubprotocol = part;
        } else if (part.startsWith("flowbeam-hmac.")) {
          sawHmacTicket = true;
          const segments = part.split(".");
          if (segments.length === 4) {
            const tsMsStr = segments[1] ?? "";
            const nonceHex = segments[2] ?? "";
            const sigHex = segments[3] ?? "";
            if (
              /^\d{10,16}$/.test(tsMsStr) &&
              /^[a-f0-9]{16,64}$/i.test(nonceHex) &&
              /^[a-f0-9]{64}$/i.test(sigHex)
            ) {
              hmacTicket = {
                tsMsStr,
                tsMs: Number(tsMsStr),
                nonceHex,
                sigHex: sigHex.toLowerCase(),
              };
            }
          }
        } else if (part.startsWith("flowbeam-secret.")) {
          protocolSecret = part.slice("flowbeam-secret.".length);
        } else if (part.startsWith("bearer.")) {
          protocolSecret = part.slice("bearer.".length);
        }
      }
    }
  }

  const bearer = extractBearerToken(request);
  const headerSecret = request.headers.get("x-flowbeam-admin-secret")?.trim() ?? null;
  const secret = bearer ?? headerSecret ?? protocolSecret;
  return { secret, hmacTicket, sawHmacTicket, echoSubprotocol };
}

async function readBoundedJson(
  request: Request,
  allowEmpty = false
): Promise<{ ok: true; data: unknown } | { ok: false; status: number; error: string }> {
  const contentLengthHeader = request.headers.get("Content-Length");
  if (contentLengthHeader !== null) {
    const declaredLength = Number(contentLengthHeader);
    if (!Number.isFinite(declaredLength) || declaredLength > MAX_JSON_BODY_BYTES) {
      return { ok: false, status: 413, error: "JSON request payload exceeds 64 KB limit." };
    }
  }

  if (!request.body) {
    return allowEmpty
      ? { ok: true, data: {} }
      : { ok: false, status: 400, error: "Request body is required." };
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        totalBytes += value.byteLength;
        if (totalBytes > MAX_JSON_BODY_BYTES) {
          await reader.cancel();
          return { ok: false, status: 413, error: "JSON request payload exceeds 64 KB limit." };
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }

  if (totalBytes === 0) {
    return allowEmpty
      ? { ok: true, data: {} }
      : { ok: false, status: 400, error: "Request body must not be empty." };
  }

  const merged = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }

  try {
    const decoded = new TextDecoder("utf-8", { fatal: true }).decode(merged);
    return { ok: true, data: JSON.parse(decoded) as unknown };
  } catch {
    return { ok: false, status: 400, error: "Malformed UTF-8 JSON request payload." };
  }
}

export class FlowBeamRelayDO extends DurableObject<Env> {
  private readonly jobWaiters = new Map<string, JobWaiter>();

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      this.initializeSchema();
    });
  }

  private initializeSchema(): void {
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY,
        token_preview TEXT NOT NULL DEFAULT '',
        account_alias TEXT NOT NULL,
        max_credits INTEGER NOT NULL,
        spent_credits INTEGER NOT NULL DEFAULT 0,
        created_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL,
        revoked INTEGER NOT NULL DEFAULT 0
      );
      CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at_ms);

      CREATE TABLE IF NOT EXISTS telemetry_cache (
        cache_key TEXT PRIMARY KEY,
        payload_json TEXT NOT NULL,
        updated_at_ms INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS pending_jobs (
        job_id TEXT PRIMARY KEY,
        token_hash TEXT NOT NULL,
        action TEXT NOT NULL,
        intent_json TEXT NOT NULL,
        reserved_credits INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL DEFAULT 'pending',
        result_json TEXT,
        credits_charged INTEGER NOT NULL DEFAULT 0,
        created_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_pending_jobs_token ON pending_jobs(token_hash, status);
      CREATE INDEX IF NOT EXISTS idx_pending_jobs_expires ON pending_jobs(expires_at_ms);

      CREATE TABLE IF NOT EXISTS ephemeral_assets (
        asset_id TEXT PRIMARY KEY,
        content_type TEXT NOT NULL,
        byte_length INTEGER NOT NULL,
        chunk_count INTEGER NOT NULL,
        sha256_hex TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_ephemeral_assets_expires ON ephemeral_assets(expires_at_ms);

      CREATE TABLE IF NOT EXISTS ephemeral_asset_chunks (
        asset_id TEXT NOT NULL,
        chunk_index INTEGER NOT NULL,
        chunk_blob BLOB NOT NULL,
        PRIMARY KEY (asset_id, chunk_index)
      );

      CREATE TABLE IF NOT EXISTS ws_nonces (
        nonce TEXT PRIMARY KEY,
        expires_at_ms INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_ws_nonces_expires ON ws_nonces(expires_at_ms);

      CREATE TABLE IF NOT EXISTS auth_failures (
        bucket_min INTEGER PRIMARY KEY,
        fail_count INTEGER NOT NULL DEFAULT 0
      );
    `);

    const cols = this.ctx.storage.sql
      .exec<{ name: string }>("PRAGMA table_info(sessions)")
      .toArray();
    if (!cols.some((c) => c.name === "token_preview")) {
      this.ctx.storage.sql.exec(
        "ALTER TABLE sessions ADD COLUMN token_preview TEXT NOT NULL DEFAULT ''"
      );
    }
  }

  override async fetch(request: Request): Promise<Response> {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: buildCorsHeaders(request, this.env) });
    }

    const url = new URL(request.url);
    const pathname = url.pathname;

    try {
      if (request.method === "GET" && pathname === "/health") {
        return jsonResponse(
          request,
          {
            ok: true,
            service: RELAY_SERVICE_NAME,
            version: RELAY_VERSION,
          },
          200,
          undefined,
          this.env
        );
      }

      if (request.method === "GET" && pathname === "/v1/sessions") {
        return await this.handleListSessions(request);
      }

      if (request.method === "POST" && pathname === "/v1/sessions") {
        return await this.handleMintSession(request);
      }

      if (request.method === "DELETE" && pathname === "/v1/sessions") {
        return await this.handleRevokeSessions(request);
      }

      if (request.method === "DELETE" && pathname.startsWith("/v1/sessions/")) {
        const sessionId = decodeURIComponent(pathname.slice("/v1/sessions/".length)).trim();
        return await this.handleRevokeSingleSession(request, sessionId);
      }

      if (request.method === "GET" && pathname === "/v1/ws") {
        return await this.handleWebSocketUpgrade(request);
      }

      if (request.method === "GET" && pathname === "/v1/status") {
        return await this.handleGetStatus(request);
      }

      if (request.method === "POST" && pathname === "/v1/intents") {
        return await this.handlePostIntent(request);
      }

      if (pathname.startsWith("/v1/assets/")) {
        const assetId = decodeURIComponent(pathname.slice("/v1/assets/".length));
        if (request.method === "PUT") {
          return await this.handlePutAsset(request, assetId);
        }
        if (request.method === "GET") {
          return await this.handleGetAsset(request, assetId);
        }
        return jsonResponse(request, { ok: false, error: "Method not allowed." }, 405, undefined, this.env);
      }

      if (pathname === "/mcp") {
        if (request.method === "POST") {
          return await this.handleMcpHttp(request);
        }
        return jsonResponse(
          request,
          { ok: false, error: "Use POST /mcp for MCP Streamable HTTP JSON-RPC 2.0." },
          405,
          { Allow: "POST, OPTIONS" },
          this.env
        );
      }

      return jsonResponse(request, { ok: false, error: "Not found." }, 404, undefined, this.env);
    } catch (error) {
      const message = error instanceof Error ? error.message : "Unexpected relay error";
      console.error(
        JSON.stringify({
          level: "error",
          service: RELAY_SERVICE_NAME,
          event: "do_unhandled_exception",
          path: pathname,
          error: message,
        })
      );
      return jsonResponse(request, { ok: false, error: "Internal relay error." }, 500, undefined, this.env);
    }
  }

  private isAdminConfigured(): boolean {
    const configured = this.env.ADMIN_PAIRING_SECRET;
    return (
      typeof configured === "string" &&
      configured.length > 0 &&
      configured !== "replace-with-32-byte-random-hex"
    );
  }

  private isAuthRateLimited(): boolean {
    const bucketMin = Math.floor(Date.now() / 60_000);
    const rows = this.ctx.storage.sql
      .exec<AuthFailureRow>(
        "SELECT fail_count FROM auth_failures WHERE bucket_min = ? LIMIT 1",
        bucketMin
      )
      .toArray();
    return Number(rows[0]?.fail_count ?? 0) >= AUTH_FAILURE_LIMIT_PER_MIN;
  }

  private async recordAuthFailure(): Promise<void> {
    const bucketMin = Math.floor(Date.now() / 60_000);
    this.ctx.storage.sql.exec(
      `INSERT INTO auth_failures (bucket_min, fail_count)
       VALUES (?, 1)
       ON CONFLICT(bucket_min) DO UPDATE SET fail_count = fail_count + 1`,
      bucketMin
    );
    await this.scheduleNextPurgeAlarm((bucketMin + AUTH_FAILURE_RETENTION_MIN + 1) * 60_000);
  }

  private authRateLimitResponse(request: Request, isMcp = false): Response {
    const message = "Too many failed authentication attempts; retry in 60s.";
    if (isMcp) {
      return jsonResponse(
        request,
        {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32001, message },
        },
        429,
        { "Retry-After": "60" },
        this.env
      );
    }
    return jsonResponse(
      request,
      { ok: false, error: message },
      429,
      { "Retry-After": "60" },
      this.env
    );
  }

  private async verifyAdmin(
    request: Request,
    allowWebSocketProtocols = false
  ): Promise<{ authorized: boolean; echoSubprotocol: string | null }> {
    const { secret, hmacTicket, sawHmacTicket, echoSubprotocol } = extractAdminCandidate(
      request,
      allowWebSocketProtocols
    );
    if (!this.isAdminConfigured()) {
      return { authorized: false, echoSubprotocol };
    }

    if (allowWebSocketProtocols && sawHmacTicket) {
      if (!hmacTicket) {
        return { authorized: false, echoSubprotocol };
      }
      const now = Date.now();
      if (!Number.isSafeInteger(hmacTicket.tsMs) || Math.abs(now - hmacTicket.tsMs) > WS_HMAC_MAX_SKEW_MS) {
        return { authorized: false, echoSubprotocol };
      }

      const sigValid = await verifyWsHmacSignatureConstantTime(
        this.env.ADMIN_PAIRING_SECRET,
        hmacTicket.tsMsStr,
        hmacTicket.nonceHex,
        hmacTicket.sigHex
      );
      if (!sigValid) {
        return { authorized: false, echoSubprotocol };
      }

      const nonceKey = hmacTicket.nonceHex.toLowerCase();
      const nonceNow = Date.now();
      const nonceExpiryMs = nonceNow + WS_NONCE_TTL_MS;
      const inserted = this.ctx.storage.transactionSync(() => {
        const existing = this.ctx.storage.sql
          .exec<NonceRow>(
            "SELECT nonce FROM ws_nonces WHERE nonce = ? AND expires_at_ms > ? LIMIT 1",
            nonceKey,
            nonceNow
          )
          .toArray();
        if (existing.length > 0) {
          return false;
        }
        this.ctx.storage.sql.exec(
          `INSERT INTO ws_nonces (nonce, expires_at_ms)
           VALUES (?, ?)
           ON CONFLICT(nonce) DO UPDATE SET expires_at_ms = excluded.expires_at_ms`,
          nonceKey,
          nonceExpiryMs
        );
        return true;
      });
      if (!inserted) {
        return { authorized: false, echoSubprotocol };
      }

      await this.scheduleNextPurgeAlarm(nonceExpiryMs);
      return { authorized: true, echoSubprotocol };
    }

    if (!secret) {
      return { authorized: false, echoSubprotocol };
    }
    const authorized = await verifySecretConstantTime(secret, this.env.ADMIN_PAIRING_SECRET);
    return { authorized, echoSubprotocol };
  }

  private async verifySessionToken(rawToken: string | null): Promise<SessionRow | null> {
    if (!rawToken || !rawToken.startsWith("fbm_sess_") || rawToken.length > 160) {
      return null;
    }
    const tokenHash = await sha256Hex(rawToken);
    const rows = this.ctx.storage.sql
      .exec<SessionRow>(
        `SELECT token_hash, account_alias, max_credits, spent_credits, created_at_ms, expires_at_ms, revoked
         FROM sessions
         WHERE token_hash = ?
         LIMIT 1`,
        tokenHash
      )
      .toArray();

    const row = rows[0];
    if (!row) return null;

    const hashMatches = await verifySecretConstantTime(row.token_hash, tokenHash);
    if (
      !hashMatches ||
      row.revoked !== 0 ||
      (row.expires_at_ms > 0 && row.expires_at_ms <= Date.now())
    ) {
      return null;
    }
    return row;
  }

  private getSessionByHash(tokenHash: string): SessionRow | null {
    const rows = this.ctx.storage.sql
      .exec<SessionRow>(
        `SELECT token_hash, account_alias, max_credits, spent_credits, created_at_ms, expires_at_ms, revoked
         FROM sessions
         WHERE token_hash = ?
         LIMIT 1`,
        tokenHash
      )
      .toArray();
    return rows[0] ?? null;
  }

  private getActiveExtensionSockets(): WebSocket[] {
    return this.ctx
      .getWebSockets(EXTENSION_WS_TAG)
      .filter((ws) => ws.readyState === WebSocket.OPEN)
      .sort((a, b) => {
        const attA = (a.deserializeAttachment() as { lastSeenAtMs?: number; connectedAtMs?: number } | null) ?? {};
        const attB = (b.deserializeAttachment() as { lastSeenAtMs?: number; connectedAtMs?: number } | null) ?? {};
        const tsA = Number(attA.lastSeenAtMs ?? attA.connectedAtMs ?? 0);
        const tsB = Number(attB.lastSeenAtMs ?? attB.connectedAtMs ?? 0);
        return tsA - tsB;
      });
  }

  private readCachedTelemetry(): AccountTelemetry {
    const rows = this.ctx.storage.sql
      .exec<TelemetryCacheRow>(
        "SELECT cache_key, payload_json, updated_at_ms FROM telemetry_cache WHERE cache_key = ? LIMIT 1",
        TELEMETRY_CACHE_KEY
      )
      .toArray();

    const row = rows[0];
    if (!row) {
      return sanitizeAccountTelemetry({});
    }

    try {
      return sanitizeAccountTelemetry(JSON.parse(row.payload_json) as unknown);
    } catch {
      return sanitizeAccountTelemetry({});
    }
  }

  private saveCachedTelemetry(rawSnapshot: unknown): AccountTelemetry {
    const sanitized = sanitizeAccountTelemetry(rawSnapshot);
    const now = Date.now();
    this.ctx.storage.sql.exec(
      `INSERT INTO telemetry_cache (cache_key, payload_json, updated_at_ms)
       VALUES (?, ?, ?)
       ON CONFLICT(cache_key) DO UPDATE SET
         payload_json = excluded.payload_json,
         updated_at_ms = excluded.updated_at_ms`,
      TELEMETRY_CACHE_KEY,
      JSON.stringify(sanitized),
      now
    );
    return sanitized;
  }

  private buildMergedTelemetry(session: SessionRow | null): AccountTelemetry {
    const cached = this.readCachedTelemetry();
    const extensionConnected = this.getActiveExtensionSockets().length > 0;
    const now = Date.now();

    const tabState =
      !extensionConnected && cached.health.tabState === "connected"
        ? "offline"
        : cached.health.tabState;

    const accountAlias =
      cached.accountAlias === "FLOW-USER" && session?.account_alias
        ? session.account_alias
        : cached.accountAlias;

    const sessionBudget = session
      ? {
          spent: session.spent_credits,
          limit: session.max_credits,
          ttlSec:
            session.expires_at_ms === 0
              ? 0
              : Math.max(0, Math.floor((session.expires_at_ms - now) / 1000)),
          ...(session.expires_at_ms === 0 ? { unexpiring: true } : {}),
        }
      : {
          spent: 0,
          limit: 0,
          ttlSec: 0,
        };

    return {
      ...cached,
      accountAlias,
      sessionBudget,
      health: {
        ...cached.health,
        tabState,
      },
    };
  }

  private async scheduleNextPurgeAlarm(candidateExpiryMs?: number): Promise<void> {
    const now = Date.now();
    const currentAlarm = await this.ctx.storage.getAlarm();
    const desired =
      candidateExpiryMs !== undefined
        ? Math.max(now + 1_000, candidateExpiryMs)
        : now + 60_000;

    if (currentAlarm === null || desired < currentAlarm) {
      await this.ctx.storage.setAlarm(desired);
    }
  }

  override async alarm(): Promise<void> {
    const now = Date.now();
    const authCutoffBucket = Math.floor(now / 60_000) - AUTH_FAILURE_RETENTION_MIN;

    this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec(
        `DELETE FROM ephemeral_asset_chunks
         WHERE asset_id IN (
           SELECT asset_id FROM ephemeral_assets WHERE expires_at_ms <= ?
         )`,
        now
      );
      this.ctx.storage.sql.exec("DELETE FROM ephemeral_assets WHERE expires_at_ms <= ?", now);
      this.ctx.storage.sql.exec("DELETE FROM pending_jobs WHERE expires_at_ms <= ?", now);
      this.ctx.storage.sql.exec(
        "DELETE FROM sessions WHERE (expires_at_ms > 0 AND expires_at_ms <= ?) OR revoked != 0",
        now
      );
      this.ctx.storage.sql.exec("DELETE FROM ws_nonces WHERE expires_at_ms <= ?", now);
      this.ctx.storage.sql.exec("DELETE FROM auth_failures WHERE bucket_min < ?", authCutoffBucket);
    });

    const nextRows = this.ctx.storage.sql
      .exec<NextExpiryRow>(
        `SELECT MIN(next_exp) AS next_ms FROM (
           SELECT MIN(expires_at_ms) AS next_exp FROM ephemeral_assets
           UNION ALL
           SELECT MIN(expires_at_ms) AS next_exp FROM pending_jobs
           UNION ALL
           SELECT MIN(expires_at_ms) AS next_exp FROM sessions WHERE expires_at_ms > 0
           UNION ALL
           SELECT MIN(expires_at_ms) AS next_exp FROM ws_nonces
           UNION ALL
           SELECT (MIN(bucket_min) + ${AUTH_FAILURE_RETENTION_MIN + 1}) * 60000 AS next_exp FROM auth_failures
         ) WHERE next_exp IS NOT NULL`
      )
      .toArray();

    const nextExpiry = nextRows[0]?.next_ms ?? null;
    if (typeof nextExpiry === "number" && Number.isFinite(nextExpiry)) {
      await this.ctx.storage.setAlarm(Math.max(now + 1_000, nextExpiry));
    }
  }

  private async handleMintSession(request: Request): Promise<Response> {
    if (!this.isAdminConfigured()) {
      return jsonResponse(
        request,
        { ok: false, error: "Relay ADMIN_PAIRING_SECRET is not configured." },
        503,
        undefined,
        this.env
      );
    }

    if (this.isAuthRateLimited()) {
      return this.authRateLimitResponse(request);
    }

    const { authorized } = await this.verifyAdmin(request, false);
    if (!authorized) {
      await this.recordAuthFailure();
      return jsonResponse(request, { ok: false, error: "Unauthorized." }, 401, undefined, this.env);
    }

    const parsed = await readBoundedJson(request, true);
    if (!parsed.ok) {
      return jsonResponse(request, { ok: false, error: parsed.error }, parsed.status, undefined, this.env);
    }
    if (!isPlainRecord(parsed.data)) {
      return jsonResponse(
        request,
        { ok: false, error: "Session request must be a JSON object." },
        400,
        undefined,
        this.env
      );
    }

    const body = parsed.data;
    const isUnexpiring = body.ttlSec === 0 || body.ttlSec === null;
    const ttlSec = isUnexpiring
      ? 0
      : body.ttlSec === undefined
        ? DEFAULT_SESSION_TTL_SEC
        : Number(body.ttlSec);
    if (!isUnexpiring && (!Number.isInteger(ttlSec) || ttlSec < 1 || ttlSec > MAX_SESSION_TTL_SEC)) {
      return jsonResponse(
        request,
        {
          ok: false,
          error: `ttlSec must be 0 (unexpiring) or an integer between 1 and ${MAX_SESSION_TTL_SEC}.`,
        },
        400,
        undefined,
        this.env
      );
    }

    const maxSessionCredits =
      body.maxSessionCredits === undefined
        ? DEFAULT_MAX_SESSION_CREDITS
        : Number(body.maxSessionCredits);
    if (
      !Number.isInteger(maxSessionCredits) ||
      maxSessionCredits < 0 ||
      maxSessionCredits > 100_000
    ) {
      return jsonResponse(
        request,
        {
          ok: false,
          error: "maxSessionCredits must be an integer between 0 and 100000.",
        },
        400,
        undefined,
        this.env
      );
    }

    const sanitizedAlias = sanitizeAccountTelemetry({
      accountAlias: body.accountAlias ?? "FLOW-USER",
    }).accountAlias;

    const rawToken = generateSecureToken("fbm_sess", 24);
    const tokenHash = await sha256Hex(rawToken);
    const sessionId = tokenHash.slice(0, 16);
    const tokenPreview = `${rawToken.slice(0, 13)}...${rawToken.slice(-4)}`;
    const now = Date.now();
    const expiresAtMs = isUnexpiring ? 0 : now + ttlSec * 1000;

    this.ctx.storage.sql.exec(
      `INSERT INTO sessions (
         token_hash, token_preview, account_alias, max_credits, spent_credits, created_at_ms, expires_at_ms, revoked
       ) VALUES (?, ?, ?, ?, 0, ?, ?, 0)`,
      tokenHash,
      tokenPreview,
      sanitizedAlias,
      maxSessionCredits,
      now,
      expiresAtMs
    );

    if (!isUnexpiring) {
      await this.scheduleNextPurgeAlarm(expiresAtMs);
    }

    return jsonResponse(
      request,
      {
        ok: true,
        sessionId,
        tokenPreview,
        token: rawToken,
        expiresAt: isUnexpiring ? null : new Date(expiresAtMs).toISOString(),
        ttlSec,
        unexpiring: isUnexpiring,
        maxSessionCredits,
        accountAlias: sanitizedAlias,
      },
      201,
      undefined,
      this.env
    );
  }

  private async handleListSessions(request: Request): Promise<Response> {
    if (!this.isAdminConfigured()) {
      return jsonResponse(
        request,
        { ok: false, error: "Relay ADMIN_PAIRING_SECRET is not configured." },
        503,
        undefined,
        this.env
      );
    }

    if (this.isAuthRateLimited()) {
      return this.authRateLimitResponse(request);
    }

    const { authorized } = await this.verifyAdmin(request, false);
    if (!authorized) {
      await this.recordAuthFailure();
      return jsonResponse(request, { ok: false, error: "Unauthorized." }, 401, undefined, this.env);
    }

    const now = Date.now();
    const rows = this.ctx.storage.sql
      .exec<SessionRow>(
        `SELECT token_hash, token_preview, account_alias, max_credits, spent_credits, created_at_ms, expires_at_ms, revoked
         FROM sessions
         WHERE revoked = 0 AND (expires_at_ms = 0 OR expires_at_ms > ?)
         ORDER BY created_at_ms DESC
         LIMIT 50`,
        now
      )
      .toArray();

    const sessions = rows.map((row) => {
      const unexpiring = row.expires_at_ms === 0;
      const preview =
        typeof row.token_preview === "string" && row.token_preview.length > 0
          ? row.token_preview
          : `fbm_sess_...#${row.token_hash.slice(0, 6)}`;
      return {
        sessionId: row.token_hash.slice(0, 16),
        tokenPreview: preview,
        accountAlias: row.account_alias,
        spentCredits: row.spent_credits,
        maxCredits: row.max_credits,
        createdAt: new Date(row.created_at_ms).toISOString(),
        expiresAt: unexpiring ? null : new Date(row.expires_at_ms).toISOString(),
        unexpiring,
        ttlSec: unexpiring ? 0 : Math.max(0, Math.floor((row.expires_at_ms - now) / 1000)),
      };
    });

    return jsonResponse(
      request,
      { ok: true, sessions, count: sessions.length },
      200,
      undefined,
      this.env
    );
  }

  private async handleRevokeSingleSession(request: Request, rawSessionId: string): Promise<Response> {
    if (!this.isAdminConfigured()) {
      return jsonResponse(
        request,
        { ok: false, error: "Relay ADMIN_PAIRING_SECRET is not configured." },
        503,
        undefined,
        this.env
      );
    }

    if (this.isAuthRateLimited()) {
      return this.authRateLimitResponse(request);
    }

    const { authorized } = await this.verifyAdmin(request, false);
    if (!authorized) {
      await this.recordAuthFailure();
      return jsonResponse(request, { ok: false, error: "Unauthorized." }, 401, undefined, this.env);
    }

    if (!/^[a-f0-9]{12,64}$/i.test(rawSessionId)) {
      return jsonResponse(
        request,
        { ok: false, error: "Invalid sessionId format." },
        400,
        undefined,
        this.env
      );
    }

    const prefix = rawSessionId.toLowerCase();
    const revokedCount = this.ctx.storage.transactionSync(() => {
      const matching = this.ctx.storage.sql
        .exec<{ token_hash: string }>(
          "SELECT token_hash FROM sessions WHERE substr(token_hash, 1, ?) = ?",
          prefix.length,
          prefix
        )
        .toArray();
      for (const m of matching) {
        this.ctx.storage.sql.exec("DELETE FROM pending_jobs WHERE token_hash = ?", m.token_hash);
        this.ctx.storage.sql.exec("DELETE FROM sessions WHERE token_hash = ?", m.token_hash);
      }
      return matching.length;
    });

    return jsonResponse(
      request,
      { ok: true, revoked: revokedCount > 0, revokedCount, sessionId: prefix },
      200,
      undefined,
      this.env
    );
  }

  private async handleRevokeSessions(request: Request): Promise<Response> {
    if (!this.isAdminConfigured()) {
      return jsonResponse(
        request,
        { ok: false, error: "Relay ADMIN_PAIRING_SECRET is not configured." },
        503,
        undefined,
        this.env
      );
    }

    if (this.isAuthRateLimited()) {
      return this.authRateLimitResponse(request);
    }

    const { authorized } = await this.verifyAdmin(request, false);
    if (!authorized) {
      await this.recordAuthFailure();
      return jsonResponse(request, { ok: false, error: "Unauthorized." }, 401, undefined, this.env);
    }

    this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec("DELETE FROM pending_jobs");
      this.ctx.storage.sql.exec("DELETE FROM sessions");
    });

    return jsonResponse(request, { ok: true, revoked: true }, 200, undefined, this.env);
  }

  private async handleWebSocketUpgrade(request: Request): Promise<Response> {
    const origin = request.headers.get("Origin");
    if (origin !== null && !isAllowedExtensionOrigin(origin, this.env)) {
      return jsonResponse(
        request,
        { ok: false, error: "Forbidden WebSocket Origin" },
        403,
        undefined,
        this.env
      );
    }

    if (!this.isAdminConfigured()) {
      return jsonResponse(
        request,
        { ok: false, error: "Relay ADMIN_PAIRING_SECRET is not configured." },
        503,
        undefined,
        this.env
      );
    }

    if (this.isAuthRateLimited()) {
      return this.authRateLimitResponse(request);
    }

    const { authorized, echoSubprotocol } = await this.verifyAdmin(request, true);
    if (!authorized) {
      await this.recordAuthFailure();
      return jsonResponse(
        request,
        { ok: false, error: "Unauthorized WebSocket upgrade." },
        401,
        undefined,
        this.env
      );
    }

    const upgradeHeader = request.headers.get("Upgrade");
    if (!upgradeHeader || upgradeHeader.toLowerCase() !== "websocket") {
      return jsonResponse(
        request,
        { ok: false, error: "Expected Upgrade: websocket." },
        426,
        undefined,
        this.env
      );
    }

    // Close any superseded half-open sockets left behind by previous Chrome extension reloads
    for (const prevWs of this.ctx.getWebSockets(EXTENSION_WS_TAG)) {
      try {
        prevWs.close(1000, "Superseded by newer extension connection");
      } catch {
        // Ignore already-closed socket
      }
    }

    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];
    const connectedNow = Date.now();

    this.ctx.acceptWebSocket(server, [EXTENSION_WS_TAG]);
    server.serializeAttachment({
      connectedAtMs: connectedNow,
      lastSeenAtMs: connectedNow,
      role: "extension",
    });

    const headers = new Headers();
    if (echoSubprotocol) {
      headers.set("Sec-WebSocket-Protocol", echoSubprotocol);
    }

    return new Response(null, {
      status: 101,
      webSocket: client,
      headers,
    });
  }

  override async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    let rawText: string;
    if (typeof message === "string") {
      if (message.length > MAX_WS_FRAME_BYTES) return;
      rawText = message;
    } else {
      if (message.byteLength > MAX_WS_FRAME_BYTES) return;
      rawText = new TextDecoder().decode(message);
    }

    let frame: unknown;
    try {
      frame = JSON.parse(rawText) as unknown;
    } catch {
      return;
    }

    if (!isPlainRecord(frame)) return;
    const prevAtt = (ws.deserializeAttachment() as Record<string, unknown> | null) ?? {};
    ws.serializeAttachment({ ...prevAtt, lastSeenAtMs: Date.now() });

    const frameType = String(frame.type ?? "");

    if (frameType === "ping") {
      ws.send(JSON.stringify({ type: "pong", ts: new Date().toISOString() }));
      return;
    }

    if (
      frameType === "status_snapshot" ||
      frameType === "heartbeat" ||
      frameType === "telemetry"
    ) {
      const snapshotSource = frame.telemetry ?? frame.status ?? frame.payload ?? frame;
      this.saveCachedTelemetry(snapshotSource);
      return;
    }

    if (frameType === "job_result") {
      const jobId = String(frame.jobId ?? frame.id ?? "").trim();
      if (!jobId) return;

      if (frame.telemetry !== undefined) {
        this.saveCachedTelemetry(frame.telemetry);
      }

      const rawCharged =
        frame.creditsCharged ??
        (isPlainRecord(frame.result) ? frame.result.creditsCharged : undefined) ??
        0;
      const numericCharged = Number(rawCharged);
      const creditsCharged =
        Number.isFinite(numericCharged) && numericCharged > 0
          ? Math.min(500, Math.floor(numericCharged))
          : 0;

      this.ctx.storage.transactionSync(() => {
        const pendingRows = this.ctx.storage.sql
          .exec<PendingJobRow>(
            `SELECT job_id, token_hash, action, intent_json, reserved_credits, status, created_at_ms, expires_at_ms
             FROM pending_jobs
             WHERE job_id = ? AND status = 'pending'
             LIMIT 1`,
            jobId
          )
          .toArray();

        const pending = pendingRows[0];
        if (pending && creditsCharged > 0) {
          this.ctx.storage.sql.exec(
            "UPDATE sessions SET spent_credits = spent_credits + ? WHERE token_hash = ?",
            creditsCharged,
            pending.token_hash
          );
        }

        this.ctx.storage.sql.exec("DELETE FROM pending_jobs WHERE job_id = ?", jobId);
      });

      const waiter = this.jobWaiters.get(jobId);
      if (waiter) {
        clearTimeout(waiter.timer);
        this.jobWaiters.delete(jobId);
        waiter.resolve({
          ok: Boolean(frame.ok),
          result: frame.result,
          ...(typeof frame.error === "string" ? { error: frame.error } : {}),
          creditsCharged,
        });
      }
    }
  }

  override async webSocketClose(
    ws: WebSocket,
    code: number,
    reason: string,
    _wasClean: boolean
  ): Promise<void> {
    try {
      ws.close(code, reason.slice(0, 120));
    } catch {
      // Socket already closed by peer.
    }
    this.failInFlightWaitersIfAllSocketsClosed();
  }

  override async webSocketError(ws: WebSocket, _error: unknown): Promise<void> {
    try {
      ws.close(1011, "WebSocket transport error");
    } catch {
      // Socket already closed.
    }
    this.failInFlightWaitersIfAllSocketsClosed();
  }

  private failInFlightWaitersIfAllSocketsClosed(): void {
    if (this.getActiveExtensionSockets().length > 0) {
      return;
    }
    this.ctx.storage.sql.exec("DELETE FROM pending_jobs WHERE status = 'pending'");
    for (const [jobId, waiter] of this.jobWaiters.entries()) {
      clearTimeout(waiter.timer);
      this.jobWaiters.delete(jobId);
      waiter.resolve({
        ok: false,
        error: "Extension WebSocket disconnected before completing job.",
        creditsCharged: 0,
      });
    }
  }

  private async handleGetStatus(request: Request): Promise<Response> {
    if (this.isAuthRateLimited()) {
      return this.authRateLimitResponse(request);
    }

    const bearer = extractBearerToken(request);
    let session: SessionRow | null = null;

    if (bearer && bearer.startsWith("fbm_sess_")) {
      session = await this.verifySessionToken(bearer);
      if (!session) {
        await this.recordAuthFailure();
        return jsonResponse(
          request,
          { ok: false, error: "Invalid or expired session token." },
          401,
          undefined,
          this.env
        );
      }
    } else {
      const { authorized } = await this.verifyAdmin(request, false);
      if (!authorized) {
        await this.recordAuthFailure();
        return jsonResponse(request, { ok: false, error: "Unauthorized." }, 401, undefined, this.env);
      }
    }

    const merged = this.buildMergedTelemetry(session);
    const extensionConnected = this.getActiveExtensionSockets().length > 0;

    return jsonResponse(
      request,
      {
        ok: true,
        extensionConnected,
        ...merged,
      },
      200,
      undefined,
      this.env
    );
  }

  private getRequiredCreditReservation(intent: ValidatedIntent): number {
    if (intent.action === "flow_generate" || intent.action === "flow_quote") {
      return intent.maxCredits;
    }
    if (intent.action === "flow_download_asset" && intent.exportTier === "4k_upscaled_paid") {
      return PAID_4K_EXPORT_CREDITS;
    }
    return 0;
  }

  private parseJobTimeoutMs(request: Request): number {
    const rawHeader = request.headers.get("X-FlowBeam-Timeout-Ms");
    if (!rawHeader) return DEFAULT_JOB_TIMEOUT_MS;
    const parsed = Number(rawHeader);
    if (!Number.isFinite(parsed)) return DEFAULT_JOB_TIMEOUT_MS;
    return Math.min(MAX_JOB_TIMEOUT_MS, Math.max(MIN_JOB_TIMEOUT_MS, Math.floor(parsed)));
  }

  private async executeValidatedIntent(
    session: SessionRow,
    intent: ValidatedIntent,
    timeoutMs: number
  ): Promise<{ status: number; payload: Record<string, unknown> }> {
    const now = Date.now();
    const requiredCredits = this.getRequiredCreditReservation(intent);
    const activeSockets = this.getActiveExtensionSockets();
    const targetSocket = activeSockets[activeSockets.length - 1] ?? null;
    const jobId = generateJobId();
    const expiresAtMs = now + timeoutMs;

    type ReserveOutcome =
      | { ok: true; session: SessionRow }
      | { ok: false; kind: "expired"; session: SessionRow | null }
      | { ok: false; kind: "budget"; session: SessionRow; inFlightReserved: number }
      | { ok: false; kind: "offline"; session: SessionRow }
      | { ok: false; kind: "concurrency"; session: SessionRow; inFlightCount: number };

    const reserve = this.ctx.storage.transactionSync((): ReserveOutcome => {
      const currentSession = this.getSessionByHash(session.token_hash);
      if (
        !currentSession ||
        currentSession.revoked !== 0 ||
        (currentSession.expires_at_ms > 0 && currentSession.expires_at_ms <= now)
      ) {
        return { ok: false, kind: "expired", session: currentSession };
      }

      const reservedRows = this.ctx.storage.sql
        .exec<ReservedSumRow>(
          `SELECT COALESCE(SUM(reserved_credits), 0) AS total_reserved,
                  COUNT(*) AS active_count
           FROM pending_jobs
           WHERE token_hash = ? AND status = 'pending' AND expires_at_ms > ?`,
          currentSession.token_hash,
          now
        )
        .toArray();
      const inFlightReserved = Number(reservedRows[0]?.total_reserved ?? 0);
      const inFlightCount = Number(reservedRows[0]?.active_count ?? 0);

      if (currentSession.spent_credits + inFlightReserved + requiredCredits > currentSession.max_credits) {
        return { ok: false, kind: "budget", session: currentSession, inFlightReserved };
      }

      if (!targetSocket) {
        return { ok: false, kind: "offline", session: currentSession };
      }

      if (inFlightCount >= MAX_CONCURRENT_JOBS) {
        return { ok: false, kind: "concurrency", session: currentSession, inFlightCount };
      }

      this.ctx.storage.sql.exec(
        `INSERT INTO pending_jobs (
           job_id, token_hash, action, intent_json, reserved_credits, status, credits_charged, created_at_ms, expires_at_ms
         ) VALUES (?, ?, ?, ?, ?, 'pending', 0, ?, ?)`,
        jobId,
        currentSession.token_hash,
        intent.action,
        JSON.stringify(intent),
        requiredCredits,
        now,
        expiresAtMs
      );

      return { ok: true, session: currentSession };
    });

    if (!reserve.ok) {
      const telemetry = this.buildMergedTelemetry(reserve.session ?? session);
      if (reserve.kind === "expired") {
        return {
          status: 401,
          payload: {
            ok: false,
            code: "SESSION_EXPIRED",
            action: intent.action,
            error: "Session token expired or revoked.",
            _telemetry: telemetry,
          },
        };
      }
      if (reserve.kind === "budget") {
        return {
          status: 402,
          payload: {
            ok: false,
            code: "SESSION_BUDGET_EXCEEDED",
            action: intent.action,
            error: `Session credit budget exceeded: spent=${reserve.session.spent_credits}, reserved=${reserve.inFlightReserved}, requested=${requiredCredits}, limit=${reserve.session.max_credits}.`,
            _telemetry: telemetry,
          },
        };
      }
      if (reserve.kind === "concurrency") {
        return {
          status: 429,
          payload: {
            ok: false,
            code: "TOO_MANY_CONCURRENT_JOBS",
            action: intent.action,
            error: `Too many concurrent in-flight jobs (${reserve.inFlightCount}/${MAX_CONCURRENT_JOBS}); retry shortly.`,
            _telemetry: telemetry,
          },
        };
      }
      if (intent.action === "flow_status") {
        return {
          status: 200,
          payload: {
            ok: true,
            action: "flow_status",
            creditsCharged: 0,
            result: telemetry,
            _telemetry: telemetry,
          },
        };
      }
      return {
        status: 503,
        payload: {
          ok: false,
          code: "EXTENSION_OFFLINE",
          action: intent.action,
          error: "No active FlowBeam Chrome extension WebSocket connected.",
          _telemetry: telemetry,
        },
      };
    }

    const freshSession = reserve.session;
    if (!targetSocket) {
      this.ctx.storage.sql.exec("DELETE FROM pending_jobs WHERE job_id = ?", jobId);
      const telemetry = this.buildMergedTelemetry(freshSession);
      return {
        status: 503,
        payload: {
          ok: false,
          code: "EXTENSION_OFFLINE",
          action: intent.action,
          error: "No active FlowBeam Chrome extension WebSocket connected.",
          _telemetry: telemetry,
        },
      };
    }

    await this.scheduleNextPurgeAlarm(expiresAtMs);

    const outcomePromise = new Promise<JobWaiterOutcome>((resolve) => {
      const timer = setTimeout(() => {
        this.jobWaiters.delete(jobId);
        this.ctx.storage.sql.exec("DELETE FROM pending_jobs WHERE job_id = ?", jobId);
        resolve({
          ok: false,
          error: `Timed out after ${timeoutMs} ms waiting for Chrome extension response.`,
          creditsCharged: 0,
        });
      }, timeoutMs);

      this.jobWaiters.set(jobId, { resolve, timer });
    });

    try {
      targetSocket.send(
        JSON.stringify({
          type: "job_dispatch",
          jobId,
          intent,
          issuedAt: new Date(now).toISOString(),
        })
      );
    } catch {
      const waiter = this.jobWaiters.get(jobId);
      if (waiter) {
        clearTimeout(waiter.timer);
        this.jobWaiters.delete(jobId);
      }
      this.ctx.storage.sql.exec("DELETE FROM pending_jobs WHERE job_id = ?", jobId);
      const telemetry = this.buildMergedTelemetry(freshSession);
      return {
        status: 503,
        payload: {
          ok: false,
          code: "EXTENSION_SEND_FAILED",
          jobId,
          action: intent.action,
          error: "Failed to dispatch intent over Chrome extension WebSocket.",
          _telemetry: telemetry,
        },
      };
    }

    const outcome = await outcomePromise;
    const updatedSession = this.getSessionByHash(freshSession.token_hash) ?? freshSession;
    const updatedTelemetry = this.buildMergedTelemetry(updatedSession);

    if (!outcome.ok) {
      return {
        status: 502,
        payload: {
          ok: false,
          jobId,
          action: intent.action,
          creditsCharged: outcome.creditsCharged,
          error: outcome.error ?? "Extension reported intent failure.",
          ...(outcome.result !== undefined ? { result: outcome.result } : {}),
          _telemetry: updatedTelemetry,
        },
      };
    }

    const spreadResult = isPlainRecord(outcome.result) ? outcome.result : {};
    return {
      status: 200,
      payload: {
        ...spreadResult,
        ok: true,
        jobId,
        action: intent.action,
        creditsCharged: outcome.creditsCharged,
        result: outcome.result ?? null,
        _telemetry: updatedTelemetry,
      },
    };
  }

  private async handlePostIntent(request: Request): Promise<Response> {
    if (this.isAuthRateLimited()) {
      return this.authRateLimitResponse(request);
    }

    const bearer = extractBearerToken(request);
    const session = await this.verifySessionToken(bearer);
    if (!session) {
      await this.recordAuthFailure();
      return jsonResponse(
        request,
        { ok: false, error: "Invalid or expired session token." },
        401,
        undefined,
        this.env
      );
    }

    const parsed = await readBoundedJson(request, false);
    if (!parsed.ok) {
      return jsonResponse(request, { ok: false, error: parsed.error }, parsed.status, undefined, this.env);
    }

    const validation = validateAgentIntent(parsed.data);
    if (!validation.ok) {
      return jsonResponse(
        request,
        {
          ok: false,
          error: validation.error,
          _telemetry: this.buildMergedTelemetry(session),
        },
        400,
        undefined,
        this.env
      );
    }

    const timeoutMs = this.parseJobTimeoutMs(request);
    const { status, payload } = await this.executeValidatedIntent(
      session,
      validation.intent,
      timeoutMs
    );
    return jsonResponse(
      request,
      payload,
      status,
      status === 429 ? { "Retry-After": "5" } : undefined,
      this.env
    );
  }

  private async handlePutAsset(request: Request, assetId: string): Promise<Response> {
    if (!this.isAdminConfigured()) {
      return jsonResponse(
        request,
        { ok: false, error: "Relay ADMIN_PAIRING_SECRET is not configured." },
        503,
        undefined,
        this.env
      );
    }

    if (this.isAuthRateLimited()) {
      return this.authRateLimitResponse(request);
    }

    const { authorized } = await this.verifyAdmin(request, false);
    if (!authorized) {
      await this.recordAuthFailure();
      return jsonResponse(
        request,
        { ok: false, error: "Unauthorized asset upload." },
        401,
        undefined,
        this.env
      );
    }

    if (!isValidAssetId(assetId)) {
      return jsonResponse(
        request,
        { ok: false, error: "assetId must be a safe alphanumeric identifier." },
        400,
        undefined,
        this.env
      );
    }

    const rawSourceUrl = request.headers.get("x-flowbeam-source-url")?.trim() ?? "";
    const isAllowedGoogleMediaCdn = (candidate: string): URL | null => {
      try {
        const parsed = new URL(candidate);
        if (parsed.protocol !== "https:") return null;
        const host = parsed.hostname.toLowerCase();
        const allowed =
          host === "storage.googleapis.com" ||
          host.endsWith(".googleusercontent.com") ||
          host.endsWith(".googlevideo.com") ||
          host.endsWith(".ggpht.com") ||
          host.endsWith(".gstatic.com") ||
          host === "flow-content.google" ||
          host.endsWith(".flow-content.google");
        return allowed ? parsed : null;
      } catch {
        return null;
      }
    };

    let sourceStream: ReadableStream<Uint8Array> | null = request.body;
    let upstreamContentType: string | null = null;
    let upstreamContentLength: string | null = request.headers.get("Content-Length");

    if (rawSourceUrl.length > 0) {
      const validatedSrc = isAllowedGoogleMediaCdn(rawSourceUrl);
      if (!validatedSrc) {
        return jsonResponse(
          request,
          { ok: false, error: "x-flowbeam-source-url must be an allowlisted HTTPS Google media CDN URL." },
          400,
          undefined,
          this.env
        );
      }
      const upstreamResp = await fetch(validatedSrc.href, { method: "GET", redirect: "follow" });
      if (upstreamResp.url && !isAllowedGoogleMediaCdn(upstreamResp.url)) {
        await upstreamResp.body?.cancel().catch(() => {});
        return jsonResponse(
          request,
          { ok: false, error: "Post-redirect media URL is outside allowlisted Google media CDNs." },
          400,
          undefined,
          this.env
        );
      }
      if (!upstreamResp.ok || !upstreamResp.body) {
        await upstreamResp.body?.cancel().catch(() => {});
        return jsonResponse(
          request,
          { ok: false, error: `Upstream media CDN returned HTTP ${upstreamResp.status}.` },
          502,
          undefined,
          this.env
        );
      }
      sourceStream = upstreamResp.body;
      upstreamContentType = upstreamResp.headers.get("Content-Type");
      upstreamContentLength = upstreamResp.headers.get("Content-Length");
    }

    if (!sourceStream) {
      return jsonResponse(
        request,
        { ok: false, error: "Asset binary stream is required." },
        400,
        undefined,
        this.env
      );
    }

    const rawSha256Header = request.headers.get("x-flowbeam-sha256");
    const headerSha256 = rawSha256Header ? rawSha256Header.trim().toLowerCase() : "";
    if (headerSha256.length > 0 && !/^[a-f0-9]{64}$/.test(headerSha256)) {
      return jsonResponse(
        request,
        { ok: false, error: "Invalid x-flowbeam-sha256 header; expected 64 hex characters." },
        422,
        undefined,
        this.env
      );
    }

    if (upstreamContentLength !== null && rawSourceUrl.length === 0) {
      const declaredBytes = Number(upstreamContentLength);
      if (!Number.isFinite(declaredBytes) || declaredBytes < 0 || declaredBytes > MAX_ASSET_BYTES) {
        return jsonResponse(
          request,
          { ok: false, error: "Asset exceeds maximum 50 MB relay cache limit." },
          413,
          undefined,
          this.env
        );
      }
    } else if (upstreamContentLength !== null && rawSourceUrl.length > 0) {
      const declaredBytes = Number(upstreamContentLength);
      if (Number.isFinite(declaredBytes) && declaredBytes > MAX_ASSET_BYTES) {
        await sourceStream.cancel().catch(() => {});
        return jsonResponse(
          request,
          { ok: false, error: "Upstream asset exceeds maximum 50 MB relay cache limit." },
          413,
          undefined,
          this.env
        );
      }
    }

    const url = new URL(request.url);
    const requestedTtlSec = Number(url.searchParams.get("ttlSec"));
    const ttlMs =
      Number.isFinite(requestedTtlSec) && requestedTtlSec >= 10
        ? Math.min(MAX_ASSET_TTL_MS, Math.floor(requestedTtlSec * 1000))
        : DEFAULT_ASSET_TTL_MS;

    const rawContentType = (
      upstreamContentType ?? request.headers.get("Content-Type") ?? "application/octet-stream"
    ).trim();
    const safeContentType =
      /^[A-Za-z0-9!#$&^_.+-]+\/[A-Za-z0-9!#$&^_.+-]+/.test(rawContentType)
        ? rawContentType.slice(0, 128)
        : "application/octet-stream";

    this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec("DELETE FROM ephemeral_asset_chunks WHERE asset_id = ?", assetId);
      this.ctx.storage.sql.exec("DELETE FROM ephemeral_assets WHERE asset_id = ?", assetId);
    });

    const reader = sourceStream.getReader();
    const digestStream =
      typeof crypto.DigestStream === "function" ? new crypto.DigestStream("SHA-256") : null;
    const digestWriter = digestStream ? digestStream.getWriter() : null;
    const fallbackHasher = digestStream ? null : new IncrementalSha256();
    if (digestStream) {
      void digestStream.digest.catch(() => {});
    }

    let buffer = new Uint8Array(ASSET_CHUNK_BYTES);
    let bufferedBytes = 0;
    let totalBytes = 0;
    let chunkIndex = 0;
    let computedSha256 = "";

    const cleanupAssetChunks = (): void => {
      this.ctx.storage.transactionSync(() => {
        this.ctx.storage.sql.exec("DELETE FROM ephemeral_asset_chunks WHERE asset_id = ?", assetId);
        this.ctx.storage.sql.exec("DELETE FROM ephemeral_assets WHERE asset_id = ?", assetId);
      });
    };

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;

        totalBytes += value.byteLength;
        if (totalBytes > MAX_ASSET_BYTES) {
          await reader.cancel();
          if (digestWriter) {
            await digestWriter.abort().catch(() => {});
          }
          cleanupAssetChunks();
          return jsonResponse(
            request,
            { ok: false, error: "Asset stream exceeded maximum 50 MB relay cache limit." },
            413,
            undefined,
            this.env
          );
        }

        let inputOffset = 0;
        while (inputOffset < value.byteLength) {
          const spaceRemaining = ASSET_CHUNK_BYTES - bufferedBytes;
          const copyLen = Math.min(spaceRemaining, value.byteLength - inputOffset);
          buffer.set(value.subarray(inputOffset, inputOffset + copyLen), bufferedBytes);
          bufferedBytes += copyLen;
          inputOffset += copyLen;

          if (bufferedBytes === ASSET_CHUNK_BYTES) {
            const sliceBuffer = buffer.buffer.slice(0, ASSET_CHUNK_BYTES);
            if (digestWriter) {
              await digestWriter.write(sliceBuffer);
            } else if (fallbackHasher) {
              fallbackHasher.update(buffer);
            }
            this.ctx.storage.sql.exec(
              "INSERT INTO ephemeral_asset_chunks (asset_id, chunk_index, chunk_blob) VALUES (?, ?, ?)",
              assetId,
              chunkIndex,
              sliceBuffer
            );
            chunkIndex += 1;
            buffer = new Uint8Array(ASSET_CHUNK_BYTES);
            bufferedBytes = 0;
          }
        }
      }

      if (bufferedBytes > 0) {
        const tailView = buffer.subarray(0, bufferedBytes);
        const tailBuffer = buffer.buffer.slice(0, bufferedBytes);
        if (digestWriter) {
          await digestWriter.write(tailBuffer);
        } else if (fallbackHasher) {
          fallbackHasher.update(tailView);
        }
        this.ctx.storage.sql.exec(
          "INSERT INTO ephemeral_asset_chunks (asset_id, chunk_index, chunk_blob) VALUES (?, ?, ?)",
          assetId,
          chunkIndex,
          tailBuffer
        );
        chunkIndex += 1;
      }

      if (digestWriter && digestStream) {
        await digestWriter.close();
        const fullDigest = await digestStream.digest;
        computedSha256 = bytesToHex(new Uint8Array(fullDigest));
      } else if (fallbackHasher) {
        computedSha256 = fallbackHasher.digestHex();
      }
    } catch (error) {
      if (digestWriter) {
        await digestWriter.abort().catch(() => {});
      }
      cleanupAssetChunks();
      throw error;
    } finally {
      reader.releaseLock();
    }

    if (headerSha256.length > 0) {
      const digestMatches = await verifySecretConstantTime(computedSha256, headerSha256);
      if (!digestMatches) {
        cleanupAssetChunks();
        return jsonResponse(
          request,
          { ok: false, error: "Asset SHA-256 checksum mismatch." },
          422,
          undefined,
          this.env
        );
      }
    }

    const now = Date.now();
    const expiresAtMs = now + ttlMs;

    this.ctx.storage.sql.exec(
      `INSERT INTO ephemeral_assets (
         asset_id, content_type, byte_length, chunk_count, sha256_hex, created_at_ms, expires_at_ms
       ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
      assetId,
      safeContentType,
      totalBytes,
      chunkIndex,
      computedSha256,
      now,
      expiresAtMs
    );

    await this.scheduleNextPurgeAlarm(expiresAtMs);

    return jsonResponse(
      request,
      {
        ok: true,
        assetId,
        contentType: safeContentType,
        byteLength: totalBytes,
        chunkCount: chunkIndex,
        sha256: computedSha256,
        expiresAt: new Date(expiresAtMs).toISOString(),
      },
      200,
      undefined,
      this.env
    );
  }

  private async handleGetAsset(request: Request, assetId: string): Promise<Response> {
    if (this.isAuthRateLimited()) {
      return this.authRateLimitResponse(request);
    }

    const bearer = extractBearerToken(request);
    let authorized = false;

    if (bearer && bearer.startsWith("fbm_sess_")) {
      const session = await this.verifySessionToken(bearer);
      authorized = session !== null;
    } else {
      const adminCheck = await this.verifyAdmin(request, false);
      authorized = adminCheck.authorized;
    }

    if (!authorized) {
      await this.recordAuthFailure();
      return jsonResponse(
        request,
        { ok: false, error: "Unauthorized asset download." },
        401,
        undefined,
        this.env
      );
    }

    if (!isValidAssetId(assetId)) {
      return jsonResponse(
        request,
        { ok: false, error: "assetId must be a safe alphanumeric identifier." },
        400,
        undefined,
        this.env
      );
    }

    const now = Date.now();
    const rows = this.ctx.storage.sql
      .exec<EphemeralAssetRow>(
        `SELECT asset_id, content_type, byte_length, chunk_count, sha256_hex, created_at_ms, expires_at_ms
         FROM ephemeral_assets
         WHERE asset_id = ? AND expires_at_ms > ?
         LIMIT 1`,
        assetId,
        now
      )
      .toArray();

    const meta = rows[0];
    if (!meta) {
      return jsonResponse(
        request,
        { ok: false, error: "Asset not found or expired." },
        404,
        undefined,
        this.env
      );
    }

    const sql = this.ctx.storage.sql;
    let nextChunkIndex = 0;
    const totalChunks = meta.chunk_count;

    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (nextChunkIndex >= totalChunks) {
          controller.close();
          return;
        }
        const chunkRows = sql
          .exec<AssetChunkRow>(
            `SELECT chunk_blob
             FROM ephemeral_asset_chunks
             WHERE asset_id = ? AND chunk_index = ?
             LIMIT 1`,
            assetId,
            nextChunkIndex
          )
          .toArray();

        const chunkRow = chunkRows[0];
        nextChunkIndex += 1;

        if (!chunkRow) {
          controller.error(new Error("Missing ephemeral asset chunk in SQLite storage."));
          return;
        }

        controller.enqueue(new Uint8Array(chunkRow.chunk_blob));
        if (nextChunkIndex >= totalChunks) {
          controller.close();
        }
      },
    });

    const headers = buildCorsHeaders(request, this.env);
    headers.set("Content-Type", meta.content_type);
    headers.set("Content-Length", String(meta.byte_length));
    headers.set("X-FlowBeam-Sha256", meta.sha256_hex);

    return new Response(stream, {
      status: 200,
      headers,
    });
  }

  private async handleMcpHttp(request: Request): Promise<Response> {
    if (this.isAuthRateLimited()) {
      return this.authRateLimitResponse(request, true);
    }

    const bearer = extractBearerToken(request);
    const session = await this.verifySessionToken(bearer);
    if (!session) {
      await this.recordAuthFailure();
      return jsonResponse(
        request,
        {
          jsonrpc: "2.0",
          id: null,
          error: {
            code: -32001,
            message: "Unauthorized: valid Bearer fbm_sess_ token required.",
          },
        },
        401,
        undefined,
        this.env
      );
    }

    const parsed = await readBoundedJson(request, false);
    if (!parsed.ok) {
      return jsonResponse(
        request,
        {
          jsonrpc: "2.0",
          id: null,
          error: {
            code: -32700,
            message: parsed.error,
          },
        },
        parsed.status,
        undefined,
        this.env
      );
    }

    const timeoutMs = this.parseJobTimeoutMs(request);

    if (Array.isArray(parsed.data)) {
      if (parsed.data.length === 0) {
        return jsonResponse(
          request,
          {
            jsonrpc: "2.0",
            id: null,
            error: { code: -32600, message: "Invalid empty JSON-RPC batch." },
          },
          400,
          undefined,
          this.env
        );
      }

      if (parsed.data.length > MAX_JSONRPC_BATCH) {
        return jsonResponse(
          request,
          {
            jsonrpc: "2.0",
            id: null,
            error: {
              code: -32600,
              message: `JSON-RPC batch size exceeds maximum of ${MAX_JSONRPC_BATCH}.`,
            },
          },
          400,
          undefined,
          this.env
        );
      }

      const responses: JsonRpcResponse[] = [];
      for (const item of parsed.data) {
        const res = await this.dispatchMcpMessage(session, item, timeoutMs);
        if (res !== null) {
          responses.push(res);
        }
      }

      if (responses.length === 0) {
        return new Response(null, {
          status: 202,
          headers: buildCorsHeaders(request, this.env),
        });
      }
      return jsonResponse(
        request,
        responses,
        200,
        {
          "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
        },
        this.env
      );
    }

    const singleResponse = await this.dispatchMcpMessage(session, parsed.data, timeoutMs);
    if (singleResponse === null) {
      const headers = buildCorsHeaders(request, this.env);
      headers.set("MCP-Protocol-Version", MCP_PROTOCOL_VERSION);
      return new Response(null, { status: 202, headers });
    }

    return jsonResponse(
      request,
      singleResponse,
      200,
      {
        "MCP-Protocol-Version": MCP_PROTOCOL_VERSION,
      },
      this.env
    );
  }

  private async dispatchMcpMessage(
    session: SessionRow,
    rawMessage: unknown,
    timeoutMs: number
  ): Promise<JsonRpcResponse | null> {
    if (!isPlainRecord(rawMessage)) {
      return {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: "Invalid JSON-RPC 2.0 request object." },
      };
    }

    const msg = rawMessage as JsonRpcRequest;
    const hasId = Object.prototype.hasOwnProperty.call(rawMessage, "id");
    const rpcId: string | number | null =
      typeof msg.id === "string" || typeof msg.id === "number" ? msg.id : null;

    if (msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
      return {
        jsonrpc: "2.0",
        id: rpcId,
        error: { code: -32600, message: 'JSON-RPC 2.0 requires jsonrpc: "2.0" and string method.' },
      };
    }

    const method = msg.method;
    const params = isPlainRecord(msg.params) ? msg.params : {};

    if (method === "notifications/initialized" || method.startsWith("notifications/")) {
      if (!hasId) {
        return null;
      }
      return { jsonrpc: "2.0", id: rpcId, result: {} };
    }

    if (!hasId) {
      return null;
    }

    if (method === "ping") {
      return { jsonrpc: "2.0", id: rpcId, result: {} };
    }

    if (method === "initialize") {
      return {
        jsonrpc: "2.0",
        id: rpcId,
        result: {
          protocolVersion: MCP_PROTOCOL_VERSION,
          capabilities: {
            tools: { listChanged: false },
            resources: { subscribe: false, listChanged: false },
          },
          serverInfo: {
            name: RELAY_SERVICE_NAME,
            version: RELAY_VERSION,
          },
        },
      };
    }

    if (method === "tools/list") {
      return {
        jsonrpc: "2.0",
        id: rpcId,
        result: {
          tools: MCP_TOOLS,
        },
      };
    }

    if (method === "tools/call") {
      const toolName = String(params.name ?? "").trim();
      if (!(ALLOWED_INTENT_ACTIONS as readonly string[]).includes(toolName)) {
        return {
          jsonrpc: "2.0",
          id: rpcId,
          error: {
            code: -32602,
            message: `Unknown FlowBeam tool "${toolName}".`,
          },
        };
      }

      const rawArgs = isPlainRecord(params.arguments) ? params.arguments : {};
      const candidatePayload = { ...rawArgs, action: toolName };
      const validation = validateAgentIntent(candidatePayload);

      if (!validation.ok) {
        const telemetry = this.buildMergedTelemetry(
          this.getSessionByHash(session.token_hash) ?? session
        );
        const errPayload = {
          ok: false,
          action: toolName,
          error: validation.error,
          _telemetry: telemetry,
        };
        return {
          jsonrpc: "2.0",
          id: rpcId,
          result: {
            content: [{ type: "text", text: JSON.stringify(errPayload) }],
            structuredContent: errPayload,
            _telemetry: telemetry,
            isError: true,
          },
        };
      }

      const execution = await this.executeValidatedIntent(session, validation.intent, timeoutMs);
      const telemetry =
        (execution.payload._telemetry as AccountTelemetry | undefined) ??
        this.buildMergedTelemetry(this.getSessionByHash(session.token_hash) ?? session);
      const isError = execution.status >= 400 || execution.payload.ok === false;

      return {
        jsonrpc: "2.0",
        id: rpcId,
        result: {
          content: [{ type: "text", text: JSON.stringify(execution.payload) }],
          structuredContent: execution.payload,
          _telemetry: telemetry,
          isError,
        },
      };
    }

    if (method === "resources/list") {
      return {
        jsonrpc: "2.0",
        id: rpcId,
        result: {
          resources: MCP_RESOURCES,
        },
      };
    }

    if (method === "resources/read") {
      const uri = String(params.uri ?? "").trim();
      if (uri !== "flow://account/status") {
        return {
          jsonrpc: "2.0",
          id: rpcId,
          error: {
            code: -32602,
            message: `Unknown resource URI "${uri}". Expected "flow://account/status".`,
          },
        };
      }

      const freshSession = this.getSessionByHash(session.token_hash) ?? session;
      const telemetry = this.buildMergedTelemetry(freshSession);

      return {
        jsonrpc: "2.0",
        id: rpcId,
        result: {
          contents: [
            {
              uri: "flow://account/status",
              mimeType: "application/json",
              text: JSON.stringify(telemetry),
            },
          ],
        },
      };
    }

    return {
      jsonrpc: "2.0",
      id: rpcId,
      error: {
        code: -32601,
        message: `Method "${method}" not found.`,
      },
    };
  }
}
