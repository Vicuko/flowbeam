#!/usr/bin/env node
/**
 * FlowBeam Zero-Dependency CLI & Stdio MCP Entrypoint (Node 22+).
 *
 * Commands:
 *  - flowbeam status [--json | --one-line]
 *  - flowbeam quote --type <image|video> --prompt <text> --max-credits <n> [--model <m>]
 *  - flowbeam generate --type <image|video> --prompt <text> --max-credits <n> [--model <m>]
 *  - flowbeam assets [--limit <n>]
 *  - flowbeam download <assetId> --out <file> [--tier <tier>] [--allow-paid-4k]
 *  - flowbeam mcp
 *  - flowbeam init [--copy-env] [--out <path>]
 *  - flowbeam --help
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

import {
  FlowBeamClient,
  formatStatusBanner,
  getZeroCreditModels,
  redactSecrets,
} from '../src/client.mjs';
import { startMcpStdioServer } from '../src/mcp-stdio.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

const HELP_TEXT = `FlowBeam v0.1.0 — Zero-trust Google Flow CLI & MCP Bridge

Usage:
  flowbeam status [--json | --one-line]
  flowbeam quote --type <image|video> --prompt <text> --max-credits <n> [--model <name>] [--aspect <ratio>] [--duration <sec>] [--start-frame <assetId>] [--ref <assetId>] [--json]
  flowbeam generate --type <image|video> --prompt <text> --max-credits <n> [--model <name>] [--aspect <ratio>] [--duration <sec>] [--start-frame <assetId>] [--ref <assetId>] [--json]
  flowbeam assets [--limit <n>] [--json]
  flowbeam download <assetId> --out <file> [--tier <270p_gif|720p_original|1080p_upscaled|4k_upscaled_paid>] [--allow-paid-4k] [--json]
  flowbeam mcp
  flowbeam init [--copy-env] [--out <target-file>]
  flowbeam --help

Environment Variables:
  FLOWBEAM_RELAY_URL      HTTPS URL of your private Cloudflare FlowBeam Relay
  FLOWBEAM_RELAY_TOKEN    Short-lived scoped session token (fbm_sess_...)
  FLOWBEAM_ACCOUNT_ALIAS  Optional opaque alias tag (e.g. FLOW-01)
`;

function printHelp() {
  process.stdout.write(HELP_TEXT);
}

export function parseCliArgs(argv) {
  return parseArgs({
    args: argv,
    allowPositionals: true,
    strict: false,
    options: {
      help: { type: 'boolean', short: 'h' },
      version: { type: 'boolean', short: 'v' },
      json: { type: 'boolean' },
      'one-line': { type: 'boolean' },
      type: { type: 'string', short: 't' },
      'media-type': { type: 'string' },
      prompt: { type: 'string', short: 'p' },
      'max-credits': { type: 'string' },
      model: { type: 'string', short: 'm' },
      aspect: { type: 'string' },
      'aspect-ratio': { type: 'string' },
      duration: { type: 'string' },
      'duration-sec': { type: 'string' },
      'start-frame': { type: 'string' },
      ref: { type: 'string', multiple: true },
      limit: { type: 'string', short: 'l' },
      asset: { type: 'string' },
      out: { type: 'string', short: 'o' },
      tier: { type: 'string' },
      'allow-paid-4k': { type: 'boolean' },
      'copy-env': { type: 'boolean' },
    },
  });
}

function toOptionalInt(raw, flagName) {
  if (raw === undefined || raw === false) return undefined;
  const parsed = Number(raw);
  if (!Number.isInteger(parsed)) {
    throw new Error(`${flagName} must be an integer.`);
  }
  return parsed;
}

export function buildGenerationParams(values) {
  const mediaType = values.type ?? values['media-type'];
  const prompt = typeof values.prompt === 'string' ? values.prompt : '';
  const maxCreditsRaw = values['max-credits'];
  if (maxCreditsRaw === undefined || maxCreditsRaw === true) {
    throw new Error('--max-credits <integer> is mandatory for quote and generate commands.');
  }
  const maxCredits = toOptionalInt(maxCreditsRaw, '--max-credits');
  const aspectRatio = values.aspect ?? values['aspect-ratio'];
  const durationSec = toOptionalInt(values.duration ?? values['duration-sec'], '--duration');
  const startFrameAssetId = typeof values['start-frame'] === 'string' ? values['start-frame'] : undefined;

  let referenceAssetIds;
  if (values.ref !== undefined) {
    const rawRefs = Array.isArray(values.ref) ? values.ref : [values.ref];
    if (rawRefs.some((entry) => typeof entry !== 'string' || !entry.trim())) {
      throw new Error('--ref <assetId> requires a non-empty asset identifier.');
    }
    referenceAssetIds = rawRefs
      .flatMap((entry) => entry.split(','))
      .map((item) => item.trim())
      .filter(Boolean);
    if (referenceAssetIds.length === 0) {
      throw new Error('--ref <assetId> requires at least one asset identifier.');
    }
  }

  return {
    mediaType: typeof mediaType === 'string' ? mediaType : '',
    prompt,
    maxCredits,
    ...(typeof values.model === 'string' ? { model: values.model } : {}),
    ...(typeof aspectRatio === 'string' ? { aspectRatio } : {}),
    ...(durationSec !== undefined ? { durationSec } : {}),
    ...(startFrameAssetId ? { startFrameAssetId } : {}),
    ...(referenceAssetIds ? { referenceAssetIds } : {}),
  };
}

async function runInit(values) {
  const templateSrc = path.join(REPO_ROOT, '.env.example');
  const lines = [
    'FlowBeam Zero-Trust Setup (3 Steps — Zero Cookies Leave Chrome):',
    '',
    '  1. Deploy Private Relay (Cloudflare Workers + SQLite Durable Object):',
    '     - Deploy packages/relay to your Cloudflare account ($0/mo free tier).',
    '     - Set your pairing secret via: wrangler secret put ADMIN_PAIRING_SECRET',
    '',
    '  2. Pair Local Chrome MV3 Extension on https://flow.google.com/:',
    '     - Load packages/extension as an unpacked extension in an isolated Chrome profile.',
    '     - Enter your Relay URL & ADMIN_PAIRING_SECRET, then click "Mint 4h Agent Token".',
    '',
    '  3. Connect Your CLI or Remote Cloud Agent:',
    '     - Export FLOWBEAM_RELAY_URL and FLOWBEAM_RELAY_TOKEN in your secure secret store',
    '       (use encrypted <credential-card> prompts in remote cloud sandboxes; never commit .env).',
    '     - Verify telemetry: npx flowbeam status --one-line',
    '     - Launch stdio MCP server: npx flowbeam mcp',
  ];

  if (values['copy-env']) {
    const destRel = typeof values.out === 'string' && values.out.trim()
      ? values.out.trim()
      : '.env.example';
    const destAbs = path.resolve(process.cwd(), destRel);
    if (fs.existsSync(templateSrc)) {
      if (destAbs !== templateSrc) {
        fs.mkdirSync(path.dirname(destAbs), { recursive: true });
        fs.copyFileSync(templateSrc, destAbs);
      }
      lines.push('', `Copied placeholder configuration template (no secrets written) -> ${path.basename(destAbs)}`);
    }
  } else {
    lines.push('', 'Tip: run "flowbeam init --copy-env --out .env.local.example" to copy placeholder variables.');
  }

  process.stdout.write(`${lines.join('\n')}\n`);
}

async function main(argv = process.argv.slice(2)) {
  const { values, positionals } = parseCliArgs(argv);
  const command = positionals[0] || '';

  if (values.version) {
    process.stdout.write('0.1.0\n');
    return;
  }

  if (values.help || !command || command === 'help') {
    printHelp();
    return;
  }

  if (command === 'mcp') {
    const server = startMcpStdioServer();
    await server.closed;
    return;
  }

  if (command === 'init') {
    await runInit(values);
    return;
  }

  const client = new FlowBeamClient();

  if (command === 'status') {
    const status = await client.getStatus();
    if (values.json) {
      process.stdout.write(`${JSON.stringify(status, null, 2)}\n`);
      return;
    }
    if (values['one-line']) {
      process.stdout.write(`${formatStatusBanner(status)}\n`);
      return;
    }
    const zeroCr = getZeroCreditModels(status);
    const lines = [
      formatStatusBanner(status),
      `  Autonomy Mode : ${status.autonomyMode}`,
      `  Daily Budget  : ${status.dailyBudget.spent}/${status.dailyBudget.limit} cr`,
      `  403 Strikes   : ${status.health.strikes403}/${status.health.maxStrikes403}`,
      `  0-Cr Models   : ${zeroCr.length > 0 ? zeroCr.join(', ') : 'none reported'}`,
      `  Updated At    : ${status.updatedAt}`,
    ];
    process.stdout.write(`${lines.join('\n')}\n`);
    return;
  }

  if (command === 'quote') {
    const params = buildGenerationParams(values);
    const res = await client.quote(params);
    if (values.json) {
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
      return;
    }
    const est = res?.quotedCredits ?? res?.estimatedCredits ?? res?.creditCost ?? 0;
    process.stdout.write(
      `Quote (${params.mediaType} · ${params.model || 'default'}): estimated ${est} cr (max ${params.maxCredits} cr)\n`
    );
    if (res?._telemetry) {
      process.stdout.write(`${formatStatusBanner(res._telemetry)}\n`);
    }
    return;
  }

  if (command === 'generate') {
    const params = buildGenerationParams(values);
    const res = await client.generate(params);
    if (values.json) {
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
      return;
    }
    const charged = res?.creditsCharged ?? 0;
    const resolvedAssetId = res?.assetId || res?.asset?.assetId || 'asset';
    process.stdout.write(
      `Generated ${resolvedAssetId} (${params.mediaType}, charged ${charged} cr)\n`
    );
    if (res?._telemetry) {
      process.stdout.write(`${formatStatusBanner(res._telemetry)}\n`);
    }
    return;
  }

  if (command === 'assets') {
    const limit = toOptionalInt(values.limit, '--limit') ?? 20;
    const res = await client.listAssets(limit);
    if (values.json) {
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
      return;
    }
    const assets = Array.isArray(res?.assets) ? res.assets : [];
    process.stdout.write(`Assets (${assets.length}):\n`);
    for (const item of assets) {
      process.stdout.write(
        `  - ${item.assetId || item.id || 'unknown'} (${item.mediaType || 'media'} · ${item.model || 'flow'})\n`
      );
    }
    if (res?._telemetry) {
      process.stdout.write(`${formatStatusBanner(res._telemetry)}\n`);
    }
    return;
  }

  if (command === 'download') {
    const assetId = positionals[1] || (typeof values.asset === 'string' ? values.asset.trim() : '');
    if (!assetId) {
      throw new Error('Usage: flowbeam download <assetId> --out <file> [--tier <tier>] [--allow-paid-4k]');
    }
    const outputPath = typeof values.out === 'string' ? values.out : '';
    if (!outputPath) {
      throw new Error('--out <file> is required for "flowbeam download".');
    }
    const exportTier = typeof values.tier === 'string' ? values.tier : '1080p_upscaled';
    const res = await client.downloadAsset({
      assetId,
      outputPath,
      exportTier,
      allowPaid4k: Boolean(values['allow-paid-4k']),
    });
    if (values.json) {
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
      return;
    }
    process.stdout.write(
      `Downloaded ${res.assetId} (${res.exportTier}, ${res.bytes} bytes)\n  File   : ${res.outputPath}\n  SHA256 : ${res.sha256}\n`
    );
    if (res?._telemetry) {
      process.stdout.write(`${formatStatusBanner(res._telemetry)}\n`);
    }
    return;
  }

  throw new Error(`Unknown command "${command}". Run "flowbeam --help" for usage.`);
}

function isDirectCliInvocation() {
  if (!process.argv[1]) return false;
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(__filename);
  } catch {
    return path.resolve(process.argv[1]) === __filename;
  }
}

if (isDirectCliInvocation()) {
  main().catch((err) => {
    process.stderr.write(`Error: ${redactSecrets(err?.message || 'FlowBeam command failed')}\n`);
    process.exitCode = 1;
  });
}
