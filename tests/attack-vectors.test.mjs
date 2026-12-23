import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { after, before, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import { FlowBeamClient, FlowBeamError, isAllowedRelayOriginUrl } from '../src/client.mjs';
import {
  MCP_PROTOCOL_VERSION,
  resolveSafeMcpOutputPath,
  startMcpStdioServer,
} from '../src/mcp-stdio.mjs';
import { generateSecureToken } from '../src/protocol.mjs';

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url));
const MOCK_EXT_ID = 'abcdefghijklmnopabcdefghijklmnop';
const FOREIGN_EXT_ID = 'ponmlkjihgfedcbaponmlkjihgfedcba';

function makeTempDir(t, prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

describe('FlowBeam Security Attack-Vector Regression Suite', () => {
  describe('1. MCP flow_download_asset sandbox & stdio JSON-RPC caps', () => {
    it('blocks path traversal, dotfiles, disallowed extensions, and symlink escapes', (t) => {
      const sandboxRoot = makeTempDir(t, 'flowbeam-sandbox-');
      const customDownloadDir = makeTempDir(t, 'flowbeam-custom-dl-');
      const outsideLink = path.join(sandboxRoot, 'link-outside');
      const outsideTarget = fs.existsSync('/etc') ? '/etc' : path.parse(sandboxRoot).root;
      fs.symlinkSync(outsideTarget, outsideLink);

      const opts = {
        cwd: sandboxRoot,
        env: { FLOWBEAM_DOWNLOAD_DIR: customDownloadDir },
      };

      const blockedPaths = [
        '../../.ssh/authorized_keys',
        '.githooks/pre-commit',
        '/etc/passwd',
        'payload.mjs',
        'evil.sh',
        '.env',
        '.env.mp4',
        path.join(sandboxRoot, 'nested', '.hidden', 'clip.mp4'),
        path.join(outsideLink, 'escape.mp4'),
      ];

      for (const candidate of blockedPaths) {
        assert.throws(
          () => resolveSafeMcpOutputPath(candidate, opts),
          (err) => {
            assert.equal(
              err?.code,
              'UNSAFE_OUTPUT_PATH',
              `Expected UNSAFE_OUTPUT_PATH for "${candidate}", got ${err?.code || err?.message}`
            );
            return true;
          },
          `Expected path to be blocked: ${candidate}`
        );
      }

      // Direct symlink escape where the target leaf file points outside allowed roots
      const outsideFile = fs.existsSync('/etc/hosts') ? '/etc/hosts' : null;
      if (outsideFile) {
        const leafLink = path.join(sandboxRoot, 'escape-leaf.mp4');
        fs.symlinkSync(outsideFile, leafLink);
        assert.throws(
          () => resolveSafeMcpOutputPath(leafLink, opts),
          (err) => err?.code === 'UNSAFE_OUTPUT_PATH',
          'Expected leaf symlink escape to be blocked with UNSAFE_OUTPUT_PATH'
        );
      }
    });

    it('allows safe media extensions inside os.tmpdir(), cwd, and FLOWBEAM_DOWNLOAD_DIR', (t) => {
      const sandboxCwd = makeTempDir(t, 'flowbeam-cwd-');
      const customDownloadDir = makeTempDir(t, 'flowbeam-dl-dir-');
      const env = { FLOWBEAM_DOWNLOAD_DIR: customDownloadDir };
      const tmpMediaPath = path.join(os.tmpdir(), `flowbeam-safe-${crypto.randomBytes(6).toString('hex')}.mp4`);
      const cwdMediaPath = path.join(sandboxCwd, 'outputs', 'frame.png');
      const customMediaPath = path.join(customDownloadDir, 'loop.gif');
      const relativeCwdPath = path.join('renders', 'preview.mp4');

      const resolvedTmp = resolveSafeMcpOutputPath(tmpMediaPath, { cwd: sandboxCwd, env: {} });
      assert.equal(resolvedTmp, path.join(fs.realpathSync(os.tmpdir()), path.basename(tmpMediaPath)));

      const resolvedCwd = resolveSafeMcpOutputPath(cwdMediaPath, { cwd: sandboxCwd, env });
      assert.equal(resolvedCwd, path.join(fs.realpathSync(sandboxCwd), 'outputs', 'frame.png'));

      const resolvedRel = resolveSafeMcpOutputPath(relativeCwdPath, { cwd: sandboxCwd, env });
      assert.equal(resolvedRel, path.join(fs.realpathSync(sandboxCwd), 'renders', 'preview.mp4'));

      const resolvedCustom = resolveSafeMcpOutputPath(customMediaPath, { cwd: sandboxCwd, env });
      assert.equal(resolvedCustom, path.join(fs.realpathSync(customDownloadDir), 'loop.gif'));
    });

    it('caps MCP stdio JSON-RPC line length (>131072 bytes) and batch size (>20 items) with -32600', async (t) => {
      const input = new PassThrough();
      const output = new PassThrough();
      const errorOutput = new PassThrough();

      const client = new FlowBeamClient({
        relayUrl: 'http://127.0.0.1:8787',
        relayToken: generateSecureToken('fbm_sess', 24),
      });

      const server = startMcpStdioServer({ input, output, errorOutput, client });
      t.after(() => server.close());

      const frames = [];
      let waiters = [];
      let stdoutBuf = '';

      output.on('data', (chunk) => {
        stdoutBuf += chunk.toString('utf8');
        let idx;
        while ((idx = stdoutBuf.indexOf('\n')) !== -1) {
          const line = stdoutBuf.slice(0, idx).trim();
          stdoutBuf = stdoutBuf.slice(idx + 1);
          if (!line) continue;
          const parsed = JSON.parse(line);
          if (waiters.length > 0) {
            const next = waiters.shift();
            next.resolve(parsed);
          } else {
            frames.push(parsed);
          }
        }
      });

      const nextFrame = () =>
        new Promise((resolve, reject) => {
          if (frames.length > 0) {
            resolve(frames.shift());
            return;
          }
          const timer = setTimeout(() => {
            waiters = waiters.filter((w) => w.resolve !== wrappedResolve);
            reject(new Error('Timed out waiting for JSON-RPC response frame'));
          }, 5_000);
          const wrappedResolve = (frame) => {
            clearTimeout(timer);
            resolve(frame);
          };
          waiters.push({ resolve: wrappedResolve });
        });

      // 1. Oversized single line (> 131_072 bytes)
      const oversizedPayload = JSON.stringify({
        jsonrpc: '2.0',
        id: 901,
        method: 'tools/list',
        params: { pad: 'a'.repeat(132_000) },
      });
      assert.equal(Buffer.byteLength(oversizedPayload, 'utf8') > 131_072, true);
      input.write(`${oversizedPayload}\n`);

      const lineCapRes = await nextFrame();
      assert.equal(lineCapRes.error?.code, -32600);

      // 2. Oversized batch array (> 20 items)
      const batch = Array.from({ length: 21 }, (_, i) => ({
        jsonrpc: '2.0',
        id: i + 1,
        method: 'tools/list',
      }));
      input.write(`${JSON.stringify(batch)}\n`);

      const batchCapRes = await nextFrame();
      assert.equal(batchCapRes.error?.code, -32600);

      // 3. Server remains responsive after rejecting malformed/oversized frames
      input.write(
        `${JSON.stringify({
          jsonrpc: '2.0',
          id: 999,
          method: 'initialize',
          params: {
            protocolVersion: MCP_PROTOCOL_VERSION,
            capabilities: {},
            clientInfo: { name: 'attack-vector-test', version: '0.1.0' },
          },
        })}\n`
      );
      const initRes = await nextFrame();
      assert.equal(initRes.id, 999);
      assert.equal(initRes.result?.protocolVersion, MCP_PROTOCOL_VERSION);
    });
  });

  describe('2. FlowBeamClient TLS enforcement on non-loopback Relay URLs', () => {
    it('rejects cleartext remote http:// URLs with INSECURE_RELAY_URL and allows https:// and loopback', async () => {
      assert.equal(isAllowedRelayOriginUrl('http://remote.example.com'), false);
      assert.equal(isAllowedRelayOriginUrl('http://127.0.0.1.evil.example.com'), false);
      assert.equal(isAllowedRelayOriginUrl('ftp://relay.example.com'), false);

      assert.equal(isAllowedRelayOriginUrl('https://relay.example.com'), true);
      assert.equal(isAllowedRelayOriginUrl('http://127.0.0.1:8787'), true);
      assert.equal(isAllowedRelayOriginUrl('http://localhost:8787'), true);
      assert.equal(isAllowedRelayOriginUrl('http://[::1]:8787'), true);

      const insecureClient = new FlowBeamClient({
        relayUrl: 'http://remote.example.com',
        relayToken: generateSecureToken('fbm_sess', 24),
      });

      await assert.rejects(
        () => insecureClient.getStatus(),
        (err) => {
          assert.equal(err instanceof FlowBeamError, true);
          assert.equal(err.code, 'INSECURE_RELAY_URL');
          return true;
        }
      );
    });
  });

  describe('3. FlowBeamClient.downloadAsset end-to-end SHA-256 verification', () => {
    const validToken = generateSecureToken('fbm_sess', 24);
    const bodyBytes = crypto.randomBytes(32 * 1024 + 17);
    const wrongDigest = crypto.createHash('sha256').update(Buffer.from('tampered-payload')).digest('hex');

    let server;
    let relayUrl;
    let sendHeaderMismatch = true;
    let intentSha256 = null;

    before(async () => {
      server = http.createServer(async (req, res) => {
        const auth = req.headers.authorization || '';
        if (auth !== `Bearer ${validToken}`) {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, code: 'UNAUTHORIZED', error: 'Unauthorized' }));
          return;
        }

        const parsed = new URL(req.url || '/', 'http://127.0.0.1');
        if (req.method === 'POST' && parsed.pathname === '/v1/intents') {
          const chunks = [];
          for await (const chunk of req) chunks.push(chunk);
          const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              ok: true,
              assetId: body.assetId,
              exportTier: body.exportTier,
              byteLength: bodyBytes.length,
              ...(intentSha256 ? { sha256: intentSha256 } : {}),
            })
          );
          return;
        }

        if (req.method === 'GET' && parsed.pathname === '/v1/assets/asset_integrity_01') {
          const headers = {
            'Content-Type': 'video/mp4',
            'Content-Length': String(bodyBytes.length),
          };
          if (sendHeaderMismatch) {
            headers['X-FlowBeam-Sha256'] = wrongDigest;
          }
          res.writeHead(200, headers);
          res.end(bodyBytes);
          return;
        }

        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'Not found' }));
      });

      await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
      relayUrl = `http://127.0.0.1:${server.address().port}`;
    });

    after(async () => {
      if (server) {
        await new Promise((resolve) => server.close(resolve));
      }
    });

    it('throws INTEGRITY_MISMATCH on X-FlowBeam-Sha256 mismatch and leaves zero files behind', async (t) => {
      const outDir = makeTempDir(t, 'flowbeam-integrity-');
      const outputPath = path.join(outDir, 'tampered.mp4');

      sendHeaderMismatch = true;
      intentSha256 = null;

      const client = new FlowBeamClient({ relayUrl, relayToken: validToken });
      await assert.rejects(
        () =>
          client.downloadAsset({
            assetId: 'asset_integrity_01',
            outputPath,
          }),
        (err) => {
          assert.equal(err instanceof FlowBeamError, true);
          assert.equal(err.code, 'INTEGRITY_MISMATCH');
          return true;
        }
      );

      assert.equal(fs.existsSync(outputPath), false);
      const leftovers = fs.readdirSync(outDir).filter((name) => name.includes('.part-'));
      assert.deepEqual(leftovers, []);
    });

    it('throws INTEGRITY_MISMATCH when intentResult.sha256 mismatches and leaves zero files behind', async (t) => {
      const outDir = makeTempDir(t, 'flowbeam-intent-sha-');
      const outputPath = path.join(outDir, 'tampered-intent.mp4');

      sendHeaderMismatch = false;
      intentSha256 = wrongDigest;

      const client = new FlowBeamClient({ relayUrl, relayToken: validToken });
      await assert.rejects(
        () =>
          client.downloadAsset({
            assetId: 'asset_integrity_01',
            outputPath,
          }),
        (err) => {
          assert.equal(err instanceof FlowBeamError, true);
          assert.equal(err.code, 'INTEGRITY_MISMATCH');
          return true;
        }
      );

      assert.equal(fs.existsSync(outputPath), false);
      assert.deepEqual(fs.readdirSync(outDir), []);
    });
  });

  describe('4. Extension service-worker privilege separation & HMAC tickets', () => {
    let prevChromeDescriptor;
    let swModule;

    before(async () => {
      prevChromeDescriptor = Object.getOwnPropertyDescriptor(globalThis, 'chrome');
      const mockChrome = {
        runtime: {
          id: MOCK_EXT_ID,
          getURL: (relPath = '') => `chrome-extension://${MOCK_EXT_ID}/${String(relPath).replace(/^\/+/, '')}`,
          onInstalled: { addListener() {} },
          onMessage: { addListener() {} },
        },
        alarms: {
          create() {},
          clear: async () => true,
          onAlarm: { addListener() {} },
        },
        storage: {
          local: {
            get: async () => ({}),
            set: async () => {},
            remove: async () => {},
          },
          session: {
            get: async () => ({}),
            set: async () => {},
            remove: async () => {},
          },
        },
        tabs: {
          query: async () => [],
          sendMessage: async () => ({}),
          onUpdated: { addListener() {} },
          onRemoved: { addListener() {} },
        },
      };
      Object.defineProperty(globalThis, 'chrome', {
        value: mockChrome,
        writable: true,
        configurable: true,
      });

      swModule = await import('../packages/extension/service-worker.js');
    });

    after(() => {
      if (prevChromeDescriptor) {
        Object.defineProperty(globalThis, 'chrome', prevChromeDescriptor);
      } else {
        delete globalThis.chrome;
      }
    });

    it('enforces popup vs flow_content sender isolation via isTrustedExtensionSender', () => {
      const { isTrustedExtensionSender } = swModule;
      assert.equal(typeof isTrustedExtensionSender, 'function');

      // popup role checks
      assert.equal(
        isTrustedExtensionSender(
          { id: MOCK_EXT_ID, url: `chrome-extension://${MOCK_EXT_ID}/popup/popup.html` },
          'popup'
        ),
        true
      );
      assert.equal(
        isTrustedExtensionSender(
          {
            id: MOCK_EXT_ID,
            url: `chrome-extension://${MOCK_EXT_ID}/popup/popup.html`,
            tab: { id: 1, url: 'https://flow.google.com/projects/demo' },
          },
          'popup'
        ),
        false
      );
      assert.equal(
        isTrustedExtensionSender(
          { id: MOCK_EXT_ID, url: `chrome-extension://${MOCK_EXT_ID}/other/page.html` },
          'popup'
        ),
        false
      );
      assert.equal(
        isTrustedExtensionSender(
          { id: FOREIGN_EXT_ID, url: `chrome-extension://${FOREIGN_EXT_ID}/popup/popup.html` },
          'popup'
        ),
        false
      );

      // flow_content role checks
      assert.equal(
        isTrustedExtensionSender(
          { id: MOCK_EXT_ID, tab: { id: 42, url: 'https://flow.google.com/projects/123' } },
          'flow_content'
        ),
        true
      );
      assert.equal(
        isTrustedExtensionSender(
          { id: MOCK_EXT_ID, tab: { id: 42, url: 'https://evil.example.com/flow.google.com/' } },
          'flow_content'
        ),
        false
      );
      assert.equal(
        isTrustedExtensionSender(
          { id: FOREIGN_EXT_ID, tab: { id: 42, url: 'https://flow.google.com/projects/123' } },
          'flow_content'
        ),
        false
      );
    });

    it('mints replay-guarded HMAC-SHA256 WebSocket subprotocol tickets without leaking the raw secret', async () => {
      const { mintWsHmacSubprotocol } = swModule;
      assert.equal(typeof mintWsHmacSubprotocol, 'function');

      const secret = crypto.randomBytes(32).toString('hex');
      const nowMs = 1_766_479_800_000;
      const ticket = await mintWsHmacSubprotocol(secret, nowMs);

      assert.equal(typeof ticket, 'string');
      assert.equal(ticket.includes(secret), false);

      const match = /^flowbeam-hmac\.(\d+)\.([a-f0-9]{16,64})\.([a-f0-9]{64})$/.exec(ticket);
      assert.ok(match, `Unexpected HMAC ticket format: ${ticket}`);

      const [, tsStr, nonceHex, sigHex] = match;
      assert.equal(tsStr, String(nowMs));

      const expectedSig = crypto
        .createHmac('sha256', secret)
        .update(`flowbeam-ws-v1:${tsStr}:${nonceHex}`)
        .digest('hex');
      assert.equal(sigHex, expectedSig);
    });
  });

  describe('5. Relay, content-script & security-check contract assertions', () => {
    it('verifies hardened controls exist in packages/relay/src/relay-do.ts', () => {
      const relaySrc = fs.readFileSync(
        path.join(REPO_ROOT, 'packages', 'relay', 'src', 'relay-do.ts'),
        'utf8'
      );

      const requiredTokens = [
        'isAllowedExtensionOrigin',
        'ALLOWED_EXTENSION_IDS',
        'ws_nonces',
        'auth_failures',
        '429',
        'Retry-After',
        'Strict-Transport-Security',
        'Content-Security-Policy',
        'X-Frame-Options',
        'Referrer-Policy',
        'MAX_JSONRPC_BATCH',
        'MAX_CONCURRENT_JOBS',
        'transactionSync',
        '422',
      ];

      for (const token of requiredTokens) {
        assert.equal(
          relaySrc.includes(token),
          true,
          `Expected packages/relay/src/relay-do.ts to include "${token}"`
        );
      }
    });

    it('verifies SSRF origin allowlist, export cap, post-redirect check, and sender guard in content-script.js', () => {
      const contentSrc = fs.readFileSync(
        path.join(REPO_ROOT, 'packages', 'extension', 'content-script.js'),
        'utf8'
      );

      const requiredTokens = [
        'isAllowedFlowMediaUrl',
        'UNSAFE_MEDIA_ORIGIN',
        'MAX_EXPORT_BYTES',
        'ASSET_TOO_LARGE',
        'resp.url',
        'sender.id === chrome.runtime.id && !sender.tab',
      ];

      for (const token of requiredTokens) {
        assert.equal(
          contentSrc.includes(token),
          true,
          `Expected packages/extension/content-script.js to include "${token}"`
        );
      }
    });

    it('verifies scripts/security-check.mjs passes maxBuffer for large git histories', () => {
      const secCheckSrc = fs.readFileSync(
        path.join(REPO_ROOT, 'scripts', 'security-check.mjs'),
        'utf8'
      );
      assert.equal(secCheckSrc.includes('maxBuffer'), true);
    });

    it('preserves null credit balances instead of coercing null to 0 and ignores passive reCAPTCHA badges', async () => {
      const { sanitizeAccountTelemetry: sanitizeNode } = await import('../src/protocol.mjs');
      const { sanitizeAccountTelemetry: sanitizeExt } = await import(
        '../packages/extension/protocol.js'
      );

      for (const fn of [sanitizeNode, sanitizeExt]) {
        const snap = fn({
          flowCredits: { remaining: null, monthlyAllowance: null, lastJobDelta: 0 },
          health: { tabState: 'connected' },
        });
        assert.equal(snap.flowCredits.remaining, null);
        assert.equal(snap.flowCredits.monthlyAllowance, null);
      }

      const contentSrc = fs.readFileSync(
        path.join(REPO_ROOT, 'packages', 'extension', 'content-script.js'),
        'utf8'
      );
      assert.equal(contentSrc.includes('.grecaptcha-badge'), true);
      assert.equal(contentSrc.includes('isElementVisibleInViewport(frame, 180, 180)'), true);
      assert.equal(contentSrc.includes("host === 'flow-content.google'"), true);
      assert.equal(contentSrc.includes("'.settings-trigger-button"), true);

      const popupCss = fs.readFileSync(
        path.join(REPO_ROOT, 'packages', 'extension', 'popup', 'popup.css'),
        'utf8'
      );
      assert.match(popupCss, /\[hidden\]\s*\{\s*display:\s*none\s*!important;/);

      const swSrc = fs.readFileSync(
        path.join(REPO_ROOT, 'packages', 'extension', 'service-worker.js'),
        'utf8'
      );
      assert.equal(swSrc.includes('WS_KEEPALIVE_INTERVAL_MS = 20_000'), true);
    });
  });
});

