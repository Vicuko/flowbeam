#!/usr/bin/env node
/**
 * FlowBeam Standards-Compliant MCP JSON-RPC 2.0 Stdio Bridge (Spec `2025-03-26`).
 *
 * Transport Invariants:
 *  - Reads newline-delimited JSON-RPC 2.0 frames from `stdin` via `node:readline`.
 *  - Emits ONLY newline-delimited JSON-RPC 2.0 frames on `stdout`.
 *  - Routes all diagnostics to `stderr` with strict bearer/session token redaction.
 *  - Embeds both human-readable summary and structured JSON with `_telemetry` in every tool call result.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';

import {
  FlowBeamClient,
  FlowBeamError,
  formatStatusBanner,
  getZeroCreditModels,
  redactSecrets,
} from './client.mjs';
import {
  ALLOWED_ASPECT_RATIOS,
  ALLOWED_EXPORT_TIERS,
  ALLOWED_MEDIA_TYPES,
  MAX_PROMPT_LENGTH,
  MAX_REFERENCE_ASSETS,
  sanitizeAccountTelemetry,
} from './protocol.mjs';

export const MCP_PROTOCOL_VERSION = '2025-03-26';
export const STATUS_RESOURCE_URI = 'flow://account/status';
export const MAX_MCP_STDIO_LINE_BYTES = 131_072; // 128 KB
export const MAX_MCP_JSONRPC_BATCH = 20;
export const ALLOWED_MCP_OUTPUT_EXTENSIONS = Object.freeze([
  '.mp4',
  '.webm',
  '.gif',
  '.png',
  '.jpg',
  '.jpeg',
  '.webp',
  '.bin',
]);

const ALLOWED_MCP_OUTPUT_EXT_SET = new Set(ALLOWED_MCP_OUTPUT_EXTENSIONS);

function unsafeOutputPathError(message) {
  return new FlowBeamError(message, { code: 'UNSAFE_OUTPUT_PATH', statusCode: 400 });
}

function canonicalizeWithNearestAncestor(absPath) {
  const normalized = path.resolve(absPath);
  const missingSegments = [];
  let cursor = normalized;

  while (true) {
    try {
      const realCursor = fs.realpathSync(cursor);
      return missingSegments.length > 0
        ? path.join(realCursor, ...missingSegments.reverse())
        : realCursor;
    } catch (err) {
      if (err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) {
        // Reject dangling symlinks so writes cannot follow a broken link outside allowed roots.
        try {
          if (fs.lstatSync(cursor).isSymbolicLink()) {
            throw unsafeOutputPathError('outputPath must not reference a dangling symbolic link.');
          }
        } catch (lstatErr) {
          if (lstatErr instanceof FlowBeamError) {
            throw lstatErr;
          }
        }
        const parent = path.dirname(cursor);
        if (parent === cursor) {
          return normalized;
        }
        missingSegments.push(path.basename(cursor));
        cursor = parent;
        continue;
      }
      throw unsafeOutputPathError(
        `Cannot safely resolve outputPath: ${err?.message || 'filesystem error'}`
      );
    }
  }
}

function resolveAllowedMcpRoots(env, cwd) {
  const roots = [fs.realpathSync(os.tmpdir())];

  const resolvedCwd = path.resolve(cwd);
  roots.push(
    fs.existsSync(resolvedCwd) ? fs.realpathSync(resolvedCwd) : canonicalizeWithNearestAncestor(resolvedCwd)
  );

  const customDir = typeof env?.FLOWBEAM_DOWNLOAD_DIR === 'string'
    ? env.FLOWBEAM_DOWNLOAD_DIR.trim()
    : '';
  if (customDir) {
    const resolvedCustom = path.resolve(customDir);
    roots.push(
      fs.existsSync(resolvedCustom)
        ? fs.realpathSync(resolvedCustom)
        : canonicalizeWithNearestAncestor(resolvedCustom)
    );
  }

  return [...new Set(roots)];
}

function isStrictlyInsideRoot(targetPath, rootPath) {
  const rel = path.relative(rootPath, targetPath);
  return Boolean(rel && rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel));
}

function hasForbiddenDotSegment(segments) {
  return segments.some((seg) => seg === '..' || /^\.[^/\\]+/.test(seg));
}

/**
 * Confines MCP `flow_download_asset` output paths to safe media extensions inside
 * os.tmpdir(), cwd, or FLOWBEAM_DOWNLOAD_DIR while blocking traversal, hidden
 * dot-segments, and symlink escapes.
 */
export function resolveSafeMcpOutputPath(
  requestedPath,
  { safeIdHint = 'asset', extHint = '.mp4', env = process.env, cwd = process.cwd() } = {}
) {
  const allowedRoots = resolveAllowedMcpRoots(env, cwd);
  const canonicalTmp = allowedRoots[0];

  if (
    requestedPath === undefined ||
    requestedPath === null ||
    (typeof requestedPath === 'string' && !requestedPath.trim())
  ) {
    const cleanId = String(safeIdHint ?? 'asset').replace(/[^A-Za-z0-9_-]/g, '') || 'asset';
    const normalizedHint = String(extHint ?? '.mp4').toLowerCase();
    const cleanExt = ALLOWED_MCP_OUTPUT_EXT_SET.has(normalizedHint) ? normalizedHint : '.mp4';
    return path.join(canonicalTmp, `flowbeam-${cleanId}${cleanExt}`);
  }

  if (typeof requestedPath !== 'string') {
    throw unsafeOutputPathError('outputPath must be a string.');
  }

  const raw = requestedPath.trim();
  if (raw.includes('\0')) {
    throw unsafeOutputPathError('outputPath must not contain null bytes.');
  }
  if (raw.endsWith('/') || raw.endsWith('\\')) {
    throw unsafeOutputPathError('outputPath must refer to a file, not a directory.');
  }

  const rawSegments = raw.split(/[/\\]+/).filter(Boolean);
  if (rawSegments.length === 0 || hasForbiddenDotSegment(rawSegments)) {
    throw unsafeOutputPathError(
      'outputPath must not contain parent traversal ("..") or hidden dot-segments.'
    );
  }

  const rawExt = path.extname(raw).toLowerCase();
  if (!ALLOWED_MCP_OUTPUT_EXT_SET.has(rawExt)) {
    throw unsafeOutputPathError(
      `Unsupported outputPath extension "${rawExt || '(none)'}". Allowed: ${ALLOWED_MCP_OUTPUT_EXTENSIONS.join(', ')}.`
    );
  }

  const resolvedBase = path.isAbsolute(raw) ? path.resolve(raw) : path.resolve(cwd, raw);
  const canonicalTarget = canonicalizeWithNearestAncestor(resolvedBase);

  const canonicalExt = path.extname(canonicalTarget).toLowerCase();
  if (!ALLOWED_MCP_OUTPUT_EXT_SET.has(canonicalExt)) {
    throw unsafeOutputPathError(
      `Resolved outputPath extension "${canonicalExt || '(none)'}" is not allowed.`
    );
  }

  const insideCleanRoot = allowedRoots.some((root) => {
    if (!isStrictlyInsideRoot(canonicalTarget, root)) {
      return false;
    }
    const relSegments = path.relative(root, canonicalTarget).split(/[/\\]+/).filter(Boolean);
    return !hasForbiddenDotSegment(relSegments);
  });

  if (!insideCleanRoot) {
    throw unsafeOutputPathError(
      'outputPath must resolve strictly inside os.tmpdir(), the current working directory, or FLOWBEAM_DOWNLOAD_DIR.'
    );
  }

  return canonicalTarget;
}

export const FLOWBEAM_MCP_TOOLS = Object.freeze([
  {
    name: 'flow_status',
    description:
      'Read live PII-masked Google Flow credit balance, session budget, active 0-credit/paid model costs, autonomy mode, and browser tab/burst health.',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
    annotations: {
      title: 'Google Flow Credit & Health Status',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: 'flow_quote',
    description:
      'Pre-verify prompt, model availability, and exact credit cost against the live Google Flow UI and session budget without generating media.',
    inputSchema: {
      type: 'object',
      properties: {
        mediaType: {
          type: 'string',
          enum: [...ALLOWED_MEDIA_TYPES],
          description: 'Target media type ("image" or "video").',
        },
        prompt: {
          type: 'string',
          maxLength: MAX_PROMPT_LENGTH,
          description: 'Generation prompt to quote.',
        },
        maxCredits: {
          type: 'integer',
          minimum: 0,
          maximum: 500,
          description: 'Explicit maximum Flow credit ceiling allowed for this operation.',
        },
        model: {
          type: 'string',
          description: 'Optional Google Flow model name (e.g. "Nano Banana 2.1", "Veo 3.1 - Lite").',
        },
        aspectRatio: {
          type: 'string',
          enum: [...ALLOWED_ASPECT_RATIOS],
          description: 'Optional output aspect ratio.',
        },
        durationSec: {
          type: 'integer',
          minimum: 3,
          maximum: 15,
          description: 'Optional video duration in seconds (3 to 15).',
        },
        startFrameAssetId: {
          type: 'string',
          pattern: '^[A-Za-z0-9_-]{3,80}$',
          description: 'Optional approved start-frame asset identifier.',
        },
        referenceAssetIds: {
          type: 'array',
          minItems: 1,
          maxItems: MAX_REFERENCE_ASSETS,
          items: {
            type: 'string',
            pattern: '^[A-Za-z0-9_-]{3,80}$',
          },
          description:
            'Optional reference ingredient asset identifiers (1 to 3 project assets for character, set, or style consistency).',
        },
      },
      required: ['mediaType', 'prompt', 'maxCredits'],
      additionalProperties: false,
    },
    annotations: {
      title: 'Quote Google Flow Credit Cost',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: 'flow_generate',
    description:
      'Execute a budgeted image or video generation intent in Google Flow subject to maxCredits, session budget, and CSPRNG human-like jitter.',
    inputSchema: {
      type: 'object',
      properties: {
        mediaType: {
          type: 'string',
          enum: [...ALLOWED_MEDIA_TYPES],
          description: 'Target media type ("image" or "video").',
        },
        prompt: {
          type: 'string',
          maxLength: MAX_PROMPT_LENGTH,
          description: 'Generation prompt.',
        },
        maxCredits: {
          type: 'integer',
          minimum: 0,
          maximum: 500,
          description: 'Mandatory hard credit ceiling for this generation.',
        },
        model: {
          type: 'string',
          description: 'Optional Google Flow model name (prefer 0-credit tiers when conserving budget).',
        },
        aspectRatio: {
          type: 'string',
          enum: [...ALLOWED_ASPECT_RATIOS],
          description: 'Optional output aspect ratio.',
        },
        durationSec: {
          type: 'integer',
          minimum: 3,
          maximum: 15,
          description: 'Optional video duration in seconds (3 to 15).',
        },
        startFrameAssetId: {
          type: 'string',
          pattern: '^[A-Za-z0-9_-]{3,80}$',
          description: 'Optional approved start-frame asset identifier.',
        },
        referenceAssetIds: {
          type: 'array',
          minItems: 1,
          maxItems: MAX_REFERENCE_ASSETS,
          items: {
            type: 'string',
            pattern: '^[A-Za-z0-9_-]{3,80}$',
          },
          description:
            'Optional reference ingredient asset identifiers (1 to 3 project assets for character, set, or style consistency).',
        },
      },
      required: ['mediaType', 'prompt', 'maxCredits'],
      additionalProperties: false,
    },
    annotations: {
      title: 'Generate Media in Google Flow',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
  },
  {
    name: 'flow_list_assets',
    description: 'List recent generated image and video assets available in the active Google Flow project.',
    inputSchema: {
      type: 'object',
      properties: {
        limit: {
          type: 'integer',
          minimum: 1,
          maximum: 100,
          default: 20,
          description: 'Maximum number of recent assets to list (1 to 100).',
        },
      },
      additionalProperties: false,
    },
    annotations: {
      title: 'List Google Flow Project Assets',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: 'flow_download_asset',
    description:
      'Trigger export and stream-download a generated Google Flow asset (1080p_upscaled 0-credit default; 4k_upscaled_paid blocked unless allowPaid4k is true) with SHA-256 verification.',
    inputSchema: {
      type: 'object',
      properties: {
        assetId: {
          type: 'string',
          pattern: '^[A-Za-z0-9_-]{3,80}$',
          description: 'Alphanumeric Google Flow asset identifier.',
        },
        exportTier: {
          type: 'string',
          enum: [...ALLOWED_EXPORT_TIERS],
          default: '1080p_upscaled',
          description: 'Export resolution tier (defaults to 0-credit 1080p_upscaled).',
        },
        allowPaid4k: {
          type: 'boolean',
          default: false,
          description: 'Must be explicitly true after user approval to permit 50-credit 4k_upscaled_paid exports.',
        },
        outputPath: {
          type: 'string',
          description: 'Local destination file path for the streamed binary asset.',
        },
      },
      required: ['assetId'],
      additionalProperties: false,
    },
    annotations: {
      title: 'Download Google Flow Asset',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
]);

const KNOWN_TOOL_NAMES = new Set(FLOWBEAM_MCP_TOOLS.map((t) => t.name));

async function resolveTelemetry(client, candidate) {
  if (candidate && typeof candidate === 'object' && !Array.isArray(candidate)) {
    return sanitizeAccountTelemetry(candidate);
  }
  if (client.isConfigured()) {
    try {
      return await client.getStatus({ timeoutMs: 2_500 });
    } catch {
      // Fall back to sanitized offline snapshot if status fetch fails.
    }
  }
  return sanitizeAccountTelemetry({});
}

function buildToolCallResult(summary, payload, { isError = false } = {}) {
  return {
    content: [
      {
        type: 'text',
        text: summary,
      },
      {
        type: 'text',
        text: JSON.stringify(payload, null, 2),
      },
    ],
    structuredContent: payload,
    isError,
  };
}

async function executeMcpTool(client, toolName, rawArgs = {}) {
  const args = rawArgs && typeof rawArgs === 'object' && !Array.isArray(rawArgs) ? rawArgs : {};

  try {
    if (toolName === 'flow_status') {
      const telemetry = await client.getStatus();
      const zeroCr = getZeroCreditModels(telemetry);
      const summaryLines = [
        formatStatusBanner(telemetry),
        `Autonomy: ${telemetry.autonomyMode} | Daily: ${telemetry.dailyBudget.spent}/${telemetry.dailyBudget.limit} cr`,
      ];
      if (zeroCr.length > 0) {
        summaryLines.push(`Live 0-credit models: ${zeroCr.join(', ')}`);
      }
      const payload = {
        ok: true,
        tool: 'flow_status',
        status: telemetry,
        _telemetry: telemetry,
      };
      return buildToolCallResult(summaryLines.join('\n'), payload);
    }

    if (toolName === 'flow_quote') {
      const result = await client.quote(args);
      const telemetry = await resolveTelemetry(client, result?._telemetry);
      const estCredits =
        result?.quotedCredits ??
        result?.estimatedCredits ??
        result?.creditCost ??
        result?.creditsCharged ??
        0;
      const payload = {
        ok: true,
        tool: 'flow_quote',
        ...result,
        _telemetry: telemetry,
      };
      const summary = [
        `Quote ready (${args.mediaType || 'media'} · ${args.model || 'default'}): estimated ${estCredits} cr (ceiling: ${args.maxCredits} cr).`,
        formatStatusBanner(telemetry),
      ].join('\n');
      return buildToolCallResult(summary, payload);
    }

    if (toolName === 'flow_generate') {
      const result = await client.generate(args);
      const telemetry = await resolveTelemetry(client, result?._telemetry);
      const charged = result?.creditsCharged ?? 0;
      const resolvedAssetId = result?.assetId ?? result?.asset?.assetId;
      const assetLabel = resolvedAssetId ? `assetId=${resolvedAssetId}` : 'completed';
      const payload = {
        ok: true,
        tool: 'flow_generate',
        ...result,
        _telemetry: telemetry,
      };
      const summary = [
        `Generation succeeded (${assetLabel}, charged ${charged} cr).`,
        formatStatusBanner(telemetry),
      ].join('\n');
      return buildToolCallResult(summary, payload);
    }

    if (toolName === 'flow_list_assets') {
      const result = await client.listAssets(args.limit);
      const telemetry = await resolveTelemetry(client, result?._telemetry);
      const assets = Array.isArray(result?.assets) ? result.assets : [];
      const payload = {
        ok: true,
        tool: 'flow_list_assets',
        ...result,
        assets,
        _telemetry: telemetry,
      };
      const summary = [
        `Listed ${assets.length} Google Flow asset(s).`,
        formatStatusBanner(telemetry),
      ].join('\n');
      return buildToolCallResult(summary, payload);
    }

    if (toolName === 'flow_download_asset') {
      const safeIdHint = String(args.assetId ?? 'asset').replace(/[^A-Za-z0-9_-]/g, '') || 'asset';
      const extHint = args.exportTier === '270p_gif' ? '.gif' : '.mp4';
      const targetPath = resolveSafeMcpOutputPath(args.outputPath, {
        safeIdHint,
        extHint,
      });

      const result = await client.downloadAsset({
        assetId: args.assetId,
        exportTier: args.exportTier ?? '1080p_upscaled',
        allowPaid4k: Boolean(args.allowPaid4k),
        outputPath: targetPath,
      });
      const telemetry = await resolveTelemetry(client, result?._telemetry);
      const payload = {
        ok: true,
        tool: 'flow_download_asset',
        assetId: result.assetId,
        exportTier: result.exportTier,
        outputPath: result.outputPath,
        bytes: result.bytes,
        sha256: result.sha256,
        contentType: result.contentType,
        _telemetry: telemetry,
      };
      const summary = [
        `Downloaded ${result.assetId} (${result.exportTier}, ${result.bytes} bytes, sha256=${result.sha256}) -> ${result.outputPath}`,
        formatStatusBanner(telemetry),
      ].join('\n');
      return buildToolCallResult(summary, payload);
    }

    const fallbackTelemetry = await resolveTelemetry(client, null);
    return buildToolCallResult(
      `Unsupported tool "${toolName}".`,
      { ok: false, error: `Unsupported tool "${toolName}".`, _telemetry: fallbackTelemetry },
      { isError: true }
    );
  } catch (err) {
    const safeError = redactSecrets(err?.message || 'FlowBeam tool execution failed');
    const telemetry = await resolveTelemetry(client, null);
    const payload = {
      ok: false,
      tool: toolName,
      code: err?.code || 'TOOL_EXECUTION_ERROR',
      error: safeError,
      _telemetry: telemetry,
    };
    const summary = [
      `FlowBeam error in ${toolName}: ${safeError}`,
      formatStatusBanner(telemetry),
    ].join('\n');
    return buildToolCallResult(summary, payload, { isError: true });
  }
}

/**
 * Starts the line-delimited JSON-RPC 2.0 MCP server over `stdin`/`stdout`.
 */
export function startMcpStdioServer(options = {}) {
  const input = options.input ?? process.stdin;
  const output = options.output ?? process.stdout;
  const errorOutput = options.errorOutput ?? process.stderr;
  const client = options.client ?? new FlowBeamClient(options);

  const logDiag = (msg) => {
    errorOutput.write(`[flowbeam-mcp] ${redactSecrets(msg)}\n`);
  };

  const writeJsonRpc = (frame) => {
    output.write(`${JSON.stringify(frame)}\n`);
  };

  const writeResult = (id, result) => {
    writeJsonRpc({ jsonrpc: '2.0', id, result });
  };

  const writeError = (id, code, message, data) => {
    const safeMessage = redactSecrets(message);
    writeJsonRpc({
      jsonrpc: '2.0',
      id: id ?? null,
      error: {
        code,
        message: safeMessage,
        ...(data !== undefined ? { data } : {}),
      },
    });
  };

  async function handleRpcMessage(msg) {
    if (!msg || typeof msg !== 'object' || Array.isArray(msg) || msg.jsonrpc !== '2.0') {
      const id = msg && typeof msg === 'object' && Object.hasOwn(msg, 'id') ? msg.id : null;
      writeError(id, -32600, 'Invalid Request: expected JSON-RPC 2.0 object.');
      return;
    }

    const hasId = Object.hasOwn(msg, 'id');
    const id = msg.id;
    const method = typeof msg.method === 'string' ? msg.method : '';
    const params = msg.params && typeof msg.params === 'object' ? msg.params : {};

    // Notifications (no `id` property) never emit a JSON-RPC response frame.
    if (!hasId) {
      if (method === 'notifications/initialized' || method.startsWith('notifications/')) {
        return;
      }
      return;
    }

    if (!method) {
      writeError(id, -32600, 'Invalid Request: missing method.');
      return;
    }

    if (method === 'initialize') {
      writeResult(id, {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: {
          tools: { listChanged: false },
          resources: { subscribe: false, listChanged: false },
        },
        serverInfo: {
          name: 'flowbeam',
          version: '0.1.0',
        },
        instructions:
          'FlowBeam zero-trust Google Flow MCP bridge. Check flow_status or _telemetry before spending credits, set an explicit integer maxCredits on every quote/generation, prefer 0-credit tiers when conserving allowance, and default downloads to 1080p_upscaled.',
      });
      return;
    }

    if (method === 'ping') {
      writeResult(id, {});
      return;
    }

    if (method === 'tools/list') {
      writeResult(id, { tools: FLOWBEAM_MCP_TOOLS });
      return;
    }

    if (method === 'tools/call') {
      const toolName = typeof params.name === 'string' ? params.name.trim() : '';
      if (!KNOWN_TOOL_NAMES.has(toolName)) {
        writeError(id, -32602, `Unknown FlowBeam tool "${toolName}".`);
        return;
      }
      const toolResult = await executeMcpTool(client, toolName, params.arguments);
      writeResult(id, toolResult);
      return;
    }

    if (method === 'resources/list') {
      writeResult(id, {
        resources: [
          {
            uri: STATUS_RESOURCE_URI,
            name: 'Google Flow Account & Credit Telemetry',
            description:
              'Live PII-masked Google Flow credit balance, session budget, active 0-credit/paid model costs, autonomy mode, and browser tab/burst health.',
            mimeType: 'application/json',
          },
        ],
      });
      return;
    }

    if (method === 'resources/read') {
      const uri = typeof params.uri === 'string' ? params.uri.trim() : '';
      if (uri !== STATUS_RESOURCE_URI) {
        writeError(id, -32602, `Unknown resource URI "${uri}". Expected "${STATUS_RESOURCE_URI}".`);
        return;
      }
      try {
        const status = await client.getStatus();
        writeResult(id, {
          contents: [
            {
              uri: STATUS_RESOURCE_URI,
              mimeType: 'application/json',
              text: JSON.stringify(status, null, 2),
            },
          ],
        });
      } catch (err) {
        writeError(id, -32603, err?.message || 'Failed reading Google Flow account status.');
      }
      return;
    }

    writeError(id, -32601, `Method not found: "${method}".`);
  }

  const rl = readline.createInterface({
    input,
    crlfDelay: Infinity,
    terminal: false,
  });

  let queue = Promise.resolve();

  rl.on('line', (rawLine) => {
    const trimmed = rawLine.trim();
    if (!trimmed) return;

    queue = queue
      .then(async () => {
        if (Buffer.byteLength(rawLine, 'utf8') > MAX_MCP_STDIO_LINE_BYTES) {
          writeError(
            null,
            -32600,
            `Invalid Request: JSON-RPC frame exceeds ${MAX_MCP_STDIO_LINE_BYTES} byte limit.`
          );
          return;
        }

        let parsed;
        try {
          parsed = JSON.parse(trimmed);
        } catch {
          writeError(null, -32700, 'Parse error: malformed JSON frame.');
          return;
        }

        if (Array.isArray(parsed)) {
          if (parsed.length === 0) {
            writeError(null, -32600, 'Invalid Request: empty batch.');
            return;
          }
          if (parsed.length > MAX_MCP_JSONRPC_BATCH) {
            writeError(
              null,
              -32600,
              `Invalid Request: batch size exceeds maximum of ${MAX_MCP_JSONRPC_BATCH}.`
            );
            return;
          }
          for (const item of parsed) {
            await handleRpcMessage(item);
          }
          return;
        }

        await handleRpcMessage(parsed);
      })
      .catch((err) => {
        logDiag(`Unhandled stdio loop error: ${err?.message || 'unknown error'}`);
      });
  });

  const closed = new Promise((resolve) => {
    rl.once('close', () => {
      queue.finally(resolve);
    });
  });

  return {
    rl,
    closed,
    close: () => rl.close(),
  };
}

const __filename = fileURLToPath(import.meta.url);
if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  startMcpStdioServer();
}
