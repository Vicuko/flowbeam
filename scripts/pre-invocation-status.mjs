#!/usr/bin/env node
/**
 * FlowBeam Fast PreInvocation Telemetry Hook (`1500 ms` AbortSignal timeout, fail-open exit `0`).
 *
 * Behavior:
 *  - Reads `FLOWBEAM_RELAY_URL` and `FLOWBEAM_RELAY_TOKEN` from `process.env`.
 *  - When invoked by an agent `PreInvocation` hook runner (JSON payload on `stdin`),
 *    emits strict `{ "injectSteps": [{ "systemMessage": { "systemMessage": "..." } }] }`
 *    on `invocationNum === 0` (and `{}` on subsequent sub-steps or when offline).
 *  - When invoked directly on the CLI with empty `stdin`, prints the crisp 1-line
 *    `formatStatusBanner` (plus live 0-credit models when available) and exits `0`.
 *  - Always fails open with exit code `0` if unconfigured, offline, or slower than `1500 ms`.
 */

import {
  FlowBeamClient,
  formatStatusBanner,
  getZeroCreditModels,
} from '../src/client.mjs';

const HOOK_TIMEOUT_MS = 1_500;

async function readNonBlockingStdin(maxWaitMs = 25) {
  if (process.stdin.isTTY) {
    return '';
  }

  return new Promise((resolve) => {
    const chunks = [];
    let settled = false;

    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      process.stdin.removeListener('data', onData);
      process.stdin.removeListener('end', finish);
      process.stdin.removeListener('error', finish);
      process.stdin.pause();
      if (typeof process.stdin.unref === 'function') {
        process.stdin.unref();
      }
      resolve(Buffer.concat(chunks).toString('utf8').trim());
    };

    const onData = (chunk) => {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
    };

    const timer = setTimeout(finish, maxWaitMs);
    process.stdin.on('data', onData);
    process.stdin.once('end', finish);
    process.stdin.once('error', finish);
    process.stdin.resume();
  });
}

function emitHookSafeEmpty(isHookJsonMode) {
  if (isHookJsonMode) {
    process.stdout.write('{}\n');
  }
}

async function main() {
  const rawStdin = await readNonBlockingStdin();
  let hookContext = null;
  if (rawStdin.startsWith('{')) {
    try {
      const parsed = JSON.parse(rawStdin);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        hookContext = parsed;
      }
    } catch {
      hookContext = null;
    }
  }

  const isHookJsonMode = Boolean(
    hookContext &&
      (Object.hasOwn(hookContext, 'hookEventName') ||
        Object.hasOwn(hookContext, 'invocationNum') ||
        Object.hasOwn(hookContext, 'conversationId'))
  );

  // Debounce intra-turn follow-up calls so the banner injects once at turn start.
  if (isHookJsonMode && typeof hookContext.invocationNum === 'number' && hookContext.invocationNum > 0) {
    emitHookSafeEmpty(true);
    return;
  }

  const client = new FlowBeamClient({ timeoutMs: HOOK_TIMEOUT_MS });
  if (!client.isConfigured()) {
    emitHookSafeEmpty(isHookJsonMode);
    return;
  }

  try {
    const status = await client.getStatus({
      timeoutMs: HOOK_TIMEOUT_MS,
      signal: AbortSignal.timeout(HOOK_TIMEOUT_MS),
    });
    const baseBanner = formatStatusBanner(status);
    const zeroCreditModels = getZeroCreditModels(status);
    const line = zeroCreditModels.length > 0
      ? `${baseBanner} | 0-cr: ${zeroCreditModels.join(', ')}`
      : baseBanner;

    if (isHookJsonMode) {
      process.stdout.write(
        `${JSON.stringify({
          injectSteps: [
            {
              systemMessage: {
                systemMessage: line,
              },
            },
          ],
        })}\n`
      );
    } else {
      process.stdout.write(`${line}\n`);
    }
  } catch {
    emitHookSafeEmpty(isHookJsonMode);
  }
}

main()
  .catch(() => {})
  .finally(() => {
    process.exitCode = 0;
  });
