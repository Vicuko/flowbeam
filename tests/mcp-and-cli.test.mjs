import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { after, before, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

import { buildGenerationParams, parseCliArgs } from '../bin/flowbeam.mjs';
import {
  FlowBeamClient,
  FlowBeamError,
  formatStatusBanner,
  redactSecrets,
} from '../src/client.mjs';
import { MCP_PROTOCOL_VERSION, STATUS_RESOURCE_URI, startMcpStdioServer } from '../src/mcp-stdio.mjs';
import { MAX_REFERENCE_ASSETS, generateSecureToken } from '../src/protocol.mjs';

const execFileAsync = promisify(execFile);
const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url));
const CLI_BIN = path.join(REPO_ROOT, 'bin', 'flowbeam.mjs');
const PRE_INVOCATION_SCRIPT = path.join(REPO_ROOT, 'scripts', 'pre-invocation-status.mjs');

function spawnScriptWithStdin(scriptPath, args, { env, stdinText = '', timeoutMs = 8_000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = execFile(
      process.execPath,
      [scriptPath, ...args],
      { cwd: REPO_ROOT, env, timeout: timeoutMs },
      (error, stdout, stderr) => {
        if (error && error.killed) {
          reject(error);
          return;
        }
        resolve({
          code: error ? error.code ?? 1 : 0,
          stdout,
          stderr,
        });
      }
    );
    if (stdinText) {
      child.stdin.write(stdinText);
    }
    child.stdin.end();
  });
}

describe('FlowBeam Client, CLI, PreInvocation Hook & Stdio MCP Bridge', () => {
  const validToken = generateSecureToken('fbm_sess', 24);
  const sampleBinaryPayload = crypto.randomBytes(64 * 1024 + 321); // >64 KiB multi-chunk binary stream
  const sampleBinarySha256 = crypto.createHash('sha256').update(sampleBinaryPayload).digest('hex');

  let mockServer;
  let baseUrl;
  let state;

  before(async () => {
    state = {
      remainingCredits: 1240,
      sessionSpent: 20,
      sessionLimit: 200,
      burst10mCount: 1,
      slowDelayMs: 0,
      lastIntent: null,
    };

    const buildMockTelemetry = () => ({
      updatedAt: '2026-12-22T22:30:00.000Z',
      accountAlias: 'FLOW-01',
      planTier: 'ULTRA',
      autonomyMode: 'checkpoint',
      flowCredits: {
        remaining: state.remainingCredits,
        monthlyAllowance: 1500,
        lastJobDelta: -20,
      },
      sessionBudget: {
        spent: state.sessionSpent,
        limit: state.sessionLimit,
        ttlSec: 14_100,
      },
      dailyBudget: {
        spent: 60,
        limit: 500,
      },
      modelsLive: {
        'Nano Banana 2.1 [Lower Priority]': 0,
        'Veo 3.1 - Lite': 10,
        'Veo 3.1 - Fast': 20,
      },
      health: {
        tabState: 'connected',
        burst10mCount: state.burst10mCount,
        strikes403: 0,
      },
    });

    mockServer = http.createServer(async (req, res) => {
      if (state.slowDelayMs > 0) {
        await new Promise((r) => setTimeout(r, state.slowDelayMs));
      }

      const auth = req.headers.authorization || '';
      if (auth !== `Bearer ${validToken}`) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            ok: false,
            code: 'UNAUTHORIZED',
            error: `Invalid token in header ${auth}`,
          })
        );
        return;
      }

      const parsedUrl = new URL(req.url || '/', 'http://127.0.0.1');

      if (req.method === 'GET' && parsedUrl.pathname === '/v1/status') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, status: buildMockTelemetry() }));
        return;
      }

      if (req.method === 'POST' && parsedUrl.pathname === '/v1/intents') {
        const chunks = [];
        for await (const chunk of req) {
          chunks.push(chunk);
        }
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
        state.lastIntent = body;

        if (body.action === 'flow_status') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true, _telemetry: buildMockTelemetry() }));
          return;
        }

        if (body.action === 'flow_quote') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              ok: true,
              quotedCredits: 10,
              creditsCharged: 0,
              withinBudget: 10 <= body.maxCredits,
              model: body.model,
              _telemetry: buildMockTelemetry(),
            })
          );
          return;
        }

        if (body.action === 'flow_generate') {
          const cost = 10;
          state.remainingCredits -= cost;
          state.sessionSpent += cost;
          state.burst10mCount += 1;
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              ok: true,
              asset: {
                assetId: 'asset_veo31_demo01',
                mediaType: body.mediaType,
              },
              quotedCredits: cost,
              creditsCharged: cost,
              _telemetry: buildMockTelemetry(),
            })
          );
          return;
        }

        if (body.action === 'flow_list_assets') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              ok: true,
              assets: [
                {
                  assetId: 'asset_veo31_demo01',
                  mediaType: 'video',
                  model: 'Veo 3.1 - Lite',
                },
              ],
              _telemetry: buildMockTelemetry(),
            })
          );
          return;
        }

        if (body.action === 'flow_download_asset') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              ok: true,
              assetId: body.assetId,
              exportTier: body.exportTier,
              byteLength: sampleBinaryPayload.length,
              sha256: sampleBinarySha256,
              _telemetry: buildMockTelemetry(),
            })
          );
          return;
        }

        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'Unknown mock action' }));
        return;
      }

      if (req.method === 'GET' && parsedUrl.pathname === '/v1/assets/asset_veo31_demo01') {
        res.writeHead(200, {
          'Content-Type': 'video/mp4',
          'Content-Length': String(sampleBinaryPayload.length),
        });
        // Stream in 16 KiB slices to exercise multi-chunk pipeline streaming
        for (let offset = 0; offset < sampleBinaryPayload.length; offset += 16_384) {
          res.write(sampleBinaryPayload.subarray(offset, offset + 16_384));
        }
        res.end();
        return;
      }

      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'Not found' }));
    });

    await new Promise((resolve) => {
      mockServer.listen(0, '127.0.0.1', resolve);
    });
    const addr = mockServer.address();
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    if (mockServer) {
      await new Promise((resolve) => mockServer.close(resolve));
    }
  });

  describe('FlowBeamClient (src/client.mjs)', () => {
    it('fetches live status, formats 1-line status banner, and redacts tokens on errors', async () => {
      const client = new FlowBeamClient({
        relayUrl: baseUrl,
        relayToken: validToken,
      });

      const status = await client.getStatus();
      assert.equal(status.accountAlias, 'FLOW-01');
      assert.equal(status.planTier, 'ULTRA');
      assert.equal(status.flowCredits.remaining, 1240);

      const banner = formatStatusBanner(status);
      assert.equal(
        banner,
        'FlowBeam [FLOW-01 · ULTRA]: 1240 cr left | Session: 20/200 cr | Burst 10m: 1/5 | Tab: connected'
      );

      // Verify bad token error strictly redacts bearer/fbm_sess secret values
      const badToken = generateSecureToken('fbm_sess', 24);
      const badClient = new FlowBeamClient({
        relayUrl: baseUrl,
        relayToken: badToken,
      });
      await assert.rejects(
        () => badClient.getStatus(),
        (err) => {
          assert.equal(err instanceof FlowBeamError, true);
          assert.equal(err.message.includes(badToken), false);
          assert.equal(redactSecrets(`Bearer ${badToken}`).includes(badToken), false);
          return true;
        }
      );
    });

    it('enforces local zero-trust intent validation and streams verified SHA-256 binary assets', async (t) => {
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'flowbeam-dl-test-'));
      t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

      const client = new FlowBeamClient({
        relayUrl: baseUrl,
        relayToken: validToken,
      });

      // Rejects forbidden smuggling keys before network call
      await assert.rejects(
        () => client.sendIntent({ action: 'flow_status', cookies: 'steal' }),
        /Forbidden field "cookies"/
      );

      // Rejects path traversal assetId
      await assert.rejects(
        () =>
          client.downloadAsset({
            assetId: '../etc/passwd',
            outputPath: path.join(tmpDir, 'out.mp4'),
          }),
        /Invalid assetId/
      );

      // Rejects paid 4K tier without explicit allowPaid4k: true
      await assert.rejects(
        () =>
          client.downloadAsset({
            assetId: 'asset_veo31_demo01',
            exportTier: '4k_upscaled_paid',
            outputPath: path.join(tmpDir, 'out4k.mp4'),
          }),
        /50 Flow credits/
      );

      const targetFile = path.join(tmpDir, 'nested', 'clip-1080p.mp4');
      const dl = await client.downloadAsset({
        assetId: 'asset_veo31_demo01',
        outputPath: targetFile,
      });

      assert.equal(dl.ok, true);
      assert.equal(dl.exportTier, '1080p_upscaled');
      assert.equal(dl.bytes, sampleBinaryPayload.length);
      assert.equal(dl.sha256, sampleBinarySha256);
      assert.equal(dl.contentType, 'video/mp4');
      assert.equal(Buffer.compare(fs.readFileSync(targetFile), sampleBinaryPayload), 0);
      assert.equal(typeof dl._telemetry.flowCredits.remaining, 'number');
    });
  });

  describe('CLI & PreInvocation Telemetry Hook', () => {
    it('runs bin/flowbeam.mjs status --one-line and --json accurately', async () => {
      const env = {
        ...process.env,
        FLOWBEAM_RELAY_URL: baseUrl,
        FLOWBEAM_RELAY_TOKEN: validToken,
      };

      const { stdout: oneLineOut } = await execFileAsync(
        process.execPath,
        [CLI_BIN, 'status', '--one-line'],
        { cwd: REPO_ROOT, env }
      );
      assert.match(
        oneLineOut.trim(),
        /^FlowBeam \[FLOW-01 · ULTRA\]: \d+ cr left \| Session: \d+\/200 cr \| Burst 10m: \d+\/5 \| Tab: connected$/
      );

      const { stdout: jsonOut } = await execFileAsync(
        process.execPath,
        [CLI_BIN, 'status', '--json'],
        { cwd: REPO_ROOT, env }
      );
      const parsed = JSON.parse(jsonOut);
      assert.equal(parsed.accountAlias, 'FLOW-01');
      assert.equal(parsed.planTier, 'ULTRA');
    });

    it('parses repeatable and comma-separated --ref flags in bin/flowbeam.mjs and enforces <= 3 cap & traversal rejection', async () => {
      const env = {
        ...process.env,
        FLOWBEAM_RELAY_URL: baseUrl,
        FLOWBEAM_RELAY_TOKEN: validToken,
      };

      // Unit check on parseCliArgs + buildGenerationParams
      const parsedMixed = parseCliArgs([
        'generate',
        '--type',
        'video',
        '--prompt',
        'Anchored shot',
        '--max-credits',
        '20',
        '--start-frame',
        'kf_shot_01',
        '--ref',
        'anchor_char_01, anchor_set_02',
        '--ref',
        'anchor_prop_03',
      ]);
      const builtParams = buildGenerationParams(parsedMixed.values);
      assert.equal(builtParams.startFrameAssetId, 'kf_shot_01');
      assert.deepEqual(builtParams.referenceAssetIds, [
        'anchor_char_01',
        'anchor_set_02',
        'anchor_prop_03',
      ]);

      // End-to-end CLI quote with repeatable + comma-separated --ref flags
      const { stdout: quoteJson } = await execFileAsync(
        process.execPath,
        [
          CLI_BIN,
          'quote',
          '--type',
          'image',
          '--prompt',
          'Keyframe anchored to character and set references',
          '--max-credits',
          '0',
          '--ref',
          'fbm_image_char01',
          '--ref',
          'fbm_image_set02,fbm_image_prop03',
          '--json',
        ],
        { cwd: REPO_ROOT, env }
      );
      const quoteRes = JSON.parse(quoteJson);
      assert.equal(quoteRes.ok, true);
      assert.deepEqual(state.lastIntent.referenceAssetIds, [
        'fbm_image_char01',
        'fbm_image_set02',
        'fbm_image_prop03',
      ]);

      // Reject > 3 references via CLI exit code != 0
      const overCapRun = await spawnScriptWithStdin(
        CLI_BIN,
        [
          'generate',
          '--type',
          'image',
          '--prompt',
          'Over 3 ingredients',
          '--max-credits',
          '0',
          '--ref',
          'ref_1,ref_2,ref_3,ref_4',
        ],
        { env }
      );
      assert.notEqual(overCapRun.code, 0);
      assert.match(overCapRun.stderr, /1 to 3/);

      // Reject traversal in --ref via CLI exit code != 0
      const traversalRun = await spawnScriptWithStdin(
        CLI_BIN,
        [
          'generate',
          '--type',
          'video',
          '--prompt',
          'Traversal ref',
          '--max-credits',
          '10',
          '--ref',
          '../etc/passwd',
        ],
        { env }
      );
      assert.notEqual(traversalRun.code, 0);
      assert.match(traversalRun.stderr, /alphanumeric/);
    });

    it('runs scripts/pre-invocation-status.mjs with live banner (CLI & JSON hook modes) and fail-open timeout', async () => {
      const liveEnv = {
        ...process.env,
        FLOWBEAM_RELAY_URL: baseUrl,
        FLOWBEAM_RELAY_TOKEN: validToken,
      };

      // 1. Direct CLI mode (empty stdin) -> 1-line banner including live 0-cr models
      const cliRun = await spawnScriptWithStdin(PRE_INVOCATION_SCRIPT, [], {
        env: liveEnv,
        stdinText: '',
      });
      assert.equal(cliRun.code, 0);
      assert.match(cliRun.stdout.trim(), /^FlowBeam \[FLOW-01 · ULTRA\]: \d+ cr left/);
      assert.match(cliRun.stdout.trim(), /0-cr: Nano Banana 2\.1 \[Lower Priority\]/);

      // 2. PreInvocation JSON hook mode (invocationNum: 0) -> injectSteps systemMessage
      const hookRun = await spawnScriptWithStdin(PRE_INVOCATION_SCRIPT, [], {
        env: liveEnv,
        stdinText: JSON.stringify({ hookEventName: 'PreInvocation', invocationNum: 0 }),
      });
      assert.equal(hookRun.code, 0);
      const hookPayload = JSON.parse(hookRun.stdout.trim());
      assert.equal(Array.isArray(hookPayload.injectSteps), true);
      assert.match(
        hookPayload.injectSteps[0].systemMessage.systemMessage,
        /FlowBeam \[FLOW-01 · ULTRA\]:/
      );

      // 3. Fail-open timeout when upstream stalls > 1500ms (must still exit 0!)
      state.slowDelayMs = 2_200;
      try {
        const started = Date.now();
        const slowRun = await spawnScriptWithStdin(PRE_INVOCATION_SCRIPT, [], {
          env: liveEnv,
          stdinText: JSON.stringify({ hookEventName: 'PreInvocation', invocationNum: 0 }),
          timeoutMs: 5_000,
        });
        const elapsed = Date.now() - started;
        assert.equal(slowRun.code, 0);
        assert.deepEqual(JSON.parse(slowRun.stdout.trim()), {});
        assert.equal(elapsed < 3_500, true, `Expected fail-open timeout <3500ms, got ${elapsed}ms`);
      } finally {
        state.slowDelayMs = 0;
      }

      // 4. Fail-open when unconfigured
      const unconfRun = await spawnScriptWithStdin(PRE_INVOCATION_SCRIPT, [], {
        env: { PATH: process.env.PATH },
        stdinText: '',
      });
      assert.equal(unconfRun.code, 0);
      assert.equal(unconfRun.stdout.trim(), '');
    });
  });

  describe('MCP JSON-RPC 2.0 Stdio Server (src/mcp-stdio.mjs)', () => {
    it('handles initialize, tools/list, tools/call (with _telemetry), resources/read, and streaming flow_download_asset', async (t) => {
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'flowbeam-mcp-test-'));
      t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

      const input = new PassThrough();
      const output = new PassThrough();
      const errorOutput = new PassThrough();

      const client = new FlowBeamClient({
        relayUrl: baseUrl,
        relayToken: validToken,
      });

      const server = startMcpStdioServer({ input, output, errorOutput, client });
      t.after(() => server.close());

      const pendingResponses = new Map();
      let stdoutBuffer = '';
      output.on('data', (chunk) => {
        stdoutBuffer += chunk.toString('utf8');
        let newlineIdx;
        while ((newlineIdx = stdoutBuffer.indexOf('\n')) !== -1) {
          const line = stdoutBuffer.slice(0, newlineIdx).trim();
          stdoutBuffer = stdoutBuffer.slice(newlineIdx + 1);
          if (!line) continue;
          const frame = JSON.parse(line);
          const resolver = pendingResponses.get(frame.id);
          if (resolver) {
            pendingResponses.delete(frame.id);
            resolver(frame);
          }
        }
      });

      const sendRequest = (id, method, params) =>
        new Promise((resolve, reject) => {
          const timer = setTimeout(() => {
            pendingResponses.delete(id);
            reject(new Error(`Timed out waiting for JSON-RPC response id=${id} (${method})`));
          }, 5_000);
          pendingResponses.set(id, (frame) => {
            clearTimeout(timer);
            resolve(frame);
          });
          input.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
        });

      // 1. initialize + notifications/initialized
      const initRes = await sendRequest(1, 'initialize', {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: {},
        clientInfo: { name: 'flowbeam-verifier', version: '0.1.0' },
      });
      assert.equal(initRes.result.protocolVersion, '2025-03-26');
      assert.equal(initRes.result.serverInfo.name, 'flowbeam');
      assert.ok(initRes.result.capabilities.tools);
      assert.ok(initRes.result.capabilities.resources);

      // Notification must not produce an output frame or break subsequent requests
      input.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`);

      // 2. tools/list (including referenceAssetIds schema validation)
      const listRes = await sendRequest(2, 'tools/list', {});
      const toolNames = listRes.result.tools.map((tool) => tool.name);
      assert.deepEqual(toolNames, [
        'flow_status',
        'flow_quote',
        'flow_generate',
        'flow_list_assets',
        'flow_download_asset',
      ]);

      for (const genToolName of ['flow_quote', 'flow_generate']) {
        const schema = listRes.result.tools.find((tool) => tool.name === genToolName)?.inputSchema;
        assert.ok(schema?.properties?.referenceAssetIds, `Missing referenceAssetIds in ${genToolName}`);
        assert.equal(schema.properties.referenceAssetIds.type, 'array');
        assert.equal(schema.properties.referenceAssetIds.minItems, 1);
        assert.equal(schema.properties.referenceAssetIds.maxItems, MAX_REFERENCE_ASSETS);
        assert.equal(schema.properties.referenceAssetIds.items.pattern, '^[A-Za-z0-9_-]{3,80}$');
      }

      // 3. tools/call -> flow_quote & flow_generate (confirming startFrameAssetId, referenceAssetIds & _telemetry!)
      const creditsBeforeGen = state.remainingCredits;
      const quoteCall = await sendRequest(3, 'tools/call', {
        name: 'flow_quote',
        arguments: {
          mediaType: 'video',
          prompt: 'Aerial tracking shot over alpine fjord at sunrise',
          maxCredits: 25,
          model: 'Veo 3.1 - Lite',
          startFrameAssetId: 'fbm_image_kf01',
          referenceAssetIds: ['fbm_image_char01', 'fbm_image_set01'],
        },
      });
      assert.equal(quoteCall.result.isError, false);
      assert.equal(state.lastIntent.startFrameAssetId, 'fbm_image_kf01');
      assert.deepEqual(state.lastIntent.referenceAssetIds, ['fbm_image_char01', 'fbm_image_set01']);
      assert.match(quoteCall.result.content[0].text, /estimated 10 cr/);
      assert.equal(quoteCall.result.structuredContent._telemetry.flowCredits.remaining, creditsBeforeGen);

      // Invalid referenceAssetIds (>3 items) returns structured MCP tool error without hitting network
      const badRefsCall = await sendRequest(31, 'tools/call', {
        name: 'flow_generate',
        arguments: {
          mediaType: 'image',
          prompt: '4 references rejected',
          maxCredits: 0,
          referenceAssetIds: ['ref_a', 'ref_b', 'ref_c', 'ref_d'],
        },
      });
      assert.equal(badRefsCall.result.isError, true);
      assert.equal(badRefsCall.result.structuredContent.code, 'INVALID_INTENT');
      assert.match(badRefsCall.result.structuredContent.error, /1 to 3/);

      const genCall = await sendRequest(4, 'tools/call', {
        name: 'flow_generate',
        arguments: {
          mediaType: 'video',
          prompt: 'Aerial tracking shot over alpine fjord at sunrise',
          maxCredits: 25,
          model: 'Veo 3.1 - Lite',
        },
      });
      assert.equal(genCall.result.isError, false);
      assert.match(genCall.result.content[0].text, /assetId=asset_veo31_demo01/);
      const genStructured = genCall.result.structuredContent;
      assert.equal(genStructured.asset.assetId, 'asset_veo31_demo01');
      assert.equal(genStructured.creditsCharged, 10);
      assert.equal(genStructured._telemetry.flowCredits.remaining, creditsBeforeGen - 10);
      const parsedJsonBlock = JSON.parse(genCall.result.content[1].text);
      assert.equal(parsedJsonBlock._telemetry.flowCredits.remaining, creditsBeforeGen - 10);

      // 4. resources/read -> flow://account/status
      const resRead = await sendRequest(5, 'resources/read', { uri: STATUS_RESOURCE_URI });
      assert.equal(resRead.result.contents.length, 1);
      assert.equal(resRead.result.contents[0].uri, 'flow://account/status');
      const resourceStatus = JSON.parse(resRead.result.contents[0].text);
      assert.equal(resourceStatus.accountAlias, 'FLOW-01');
      assert.equal(resourceStatus.flowCredits.remaining, creditsBeforeGen - 10);

      // 5. tools/call -> flow_download_asset with SHA-256 stream verification
      const mcpDestFile = path.join(tmpDir, 'mcp-streamed.mp4');
      const dlCall = await sendRequest(6, 'tools/call', {
        name: 'flow_download_asset',
        arguments: {
          assetId: 'asset_veo31_demo01',
          exportTier: '1080p_upscaled',
          outputPath: mcpDestFile,
        },
      });
      assert.equal(dlCall.result.isError, false);
      const dlStructured = dlCall.result.structuredContent;
      assert.equal(dlStructured.bytes, sampleBinaryPayload.length);
      assert.equal(dlStructured.sha256, sampleBinarySha256);
      assert.equal(dlStructured._telemetry.flowCredits.remaining, creditsBeforeGen - 10);
      assert.equal(Buffer.compare(fs.readFileSync(mcpDestFile), sampleBinaryPayload), 0);
    });
  });
});
