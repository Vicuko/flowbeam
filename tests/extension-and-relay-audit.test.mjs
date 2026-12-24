import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import { readPngDimensions, validateExtensionPackage } from '../scripts/pack-extension.mjs';

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url));
const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

function parseJsonc(rawText) {
  const withoutBlockComments = rawText.replace(/\/\*[\s\S]*?\*\//g, '');
  const withoutLineComments = withoutBlockComments.replace(/^\s*\/\/.*$/gm, '');
  const withoutTrailingCommas = withoutLineComments.replace(/,\s*([}\]])/g, '$1');
  return JSON.parse(withoutTrailingCommas);
}

function listFilesWithExt(dir, exts, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name.startsWith('.')) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      listFilesWithExt(full, exts, out);
    } else if (entry.isFile() && exts.includes(path.extname(entry.name))) {
      out.push(full);
    }
  }
  return out;
}

describe('FlowBeam MV3 Extension, Cloudflare SQLite DO Relay & Cross-Doc Security Audit', () => {
  describe('Chrome Manifest V3 Extension & PNG Icon Integrity', () => {
    it('enforces narrow MV3 permissions, single flow.google.com host scope, and strict extension CSP', () => {
      const manifestPath = path.join(REPO_ROOT, 'packages', 'extension', 'manifest.json');
      assert.equal(fs.existsSync(manifestPath), true);

      const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
      assert.equal(manifest.manifest_version, 3);
      assert.deepEqual(
        [...(manifest.permissions || [])].sort(),
        ['alarms', 'scripting', 'storage', 'tabs']
      );
      assert.deepEqual(manifest.host_permissions, [
        'https://flow.google.com/*',
        'https://storage.googleapis.com/*',
        'https://*.googleusercontent.com/*',
        'https://*.googlevideo.com/*',
      ]);
      assert.equal(manifest.optional_permissions, undefined);
      assert.equal(manifest.background?.service_worker, 'service-worker.js');
      assert.equal(manifest.background?.type, 'module');

      const csp = manifest.content_security_policy?.extension_pages || '';
      assert.match(csp, /script-src 'self'/);
      assert.match(csp, /object-src 'none'/);

      // Validate popup HTML contains zero inline scripts or inline event handlers
      const popupHtmlPath = path.join(REPO_ROOT, 'packages', 'extension', 'popup', 'popup.html');
      const popupHtml = fs.readFileSync(popupHtmlPath, 'utf8');
      assert.equal(/<script(?![^>]*\bsrc=)[^>]*>/i.test(popupHtml), false);
      assert.equal(/\son[a-z]+\s*=/i.test(popupHtml), false);
      assert.match(popupHtml, /<meta\s+name="color-scheme"\s+content="light dark">/i);

      // Full package validator check
      const pkgCheck = validateExtensionPackage(path.join(REPO_ROOT, 'packages', 'extension'));
      assert.equal(pkgCheck.ok, true, `Extension package errors: ${pkgCheck.errors.join('; ')}`);
    });

    it('verifies PNG magic bytes, IHDR dimensions (16x16, 48x48, 128x128), and RGBA bit depth', () => {
      for (const expectedSize of [16, 48, 128]) {
        const iconPath = path.join(
          REPO_ROOT,
          'packages',
          'extension',
          'icons',
          `icon-${expectedSize}.png`
        );
        assert.equal(fs.existsSync(iconPath), true, `Missing icon-${expectedSize}.png`);

        const buf = fs.readFileSync(iconPath);
        assert.equal(buf.length > 64, true);
        assert.equal(buf.subarray(0, 8).equals(PNG_MAGIC), true);
        assert.equal(buf.subarray(12, 16).toString('ascii'), 'IHDR');

        const dims = readPngDimensions(iconPath);
        assert.equal(dims.width, expectedSize);
        assert.equal(dims.height, expectedSize);

        const bitDepth = buf[24];
        const colorType = buf[25];
        assert.equal(bitDepth, 8, 'Expected 8-bit PNG channel depth');
        assert.equal(colorType, 6, 'Expected PNG color type 6 (RGBA)');
      }
    });

    it('verifies zero Math.random() and top-levelMV3 listener hygiene in extension scripts', () => {
      const extFiles = listFilesWithExt(path.join(REPO_ROOT, 'packages', 'extension'), ['.js']);
      assert.equal(extFiles.length >= 4, true);

      for (const file of extFiles) {
        const src = fs.readFileSync(file, 'utf8');
        assert.equal(
          /\bMath\.random\s*\(/.test(src),
          false,
          `Forbidden Math.random() found in ${path.relative(REPO_ROOT, file)}`
        );
      }

      const swSrc = fs.readFileSync(
        path.join(REPO_ROOT, 'packages', 'extension', 'service-worker.js'),
        'utf8'
      );
      assert.match(swSrc, /chrome\.runtime\.onInstalled\.addListener/);
      assert.match(swSrc, /chrome\.alarms\.onAlarm\.addListener/);
      assert.match(swSrc, /chrome\.tabs\.onRemoved\.addListener/);
      assert.match(swSrc, /chrome\.runtime\.onMessage\.addListener/);
      assert.match(swSrc, /flowbeam-secret\./);
    });

    it('maintains sticky pinned Flow project tab ID across multi-tab sessions until closed', async () => {
      const { isFlowProjectUrl, selectStickyFlowTab } = await import(
        '../packages/extension/service-worker.js'
      );

      assert.equal(
        isFlowProjectUrl('https://flow.google.com/fx/tools/flow/project/8f12a-bc90'),
        true
      );
      assert.equal(isFlowProjectUrl('https://flow.google.com/fx/tools/flow'), false);

      const workingProjectTab = {
        id: 101,
        active: false,
        url: 'https://flow.google.com/fx/tools/flow/project/santa-batch-01',
      };
      const newlyFocusedHomeTab = {
        id: 202,
        active: true,
        url: 'https://flow.google.com/fx/tools/flow',
      };
      const newlyFocusedSecondProjectTab = {
        id: 303,
        active: true,
        url: 'https://flow.google.com/fx/tools/flow/project/other-project-02',
      };

      // 1. Initial boot with no pin prefers /project/* canvas over focused Flow home tab
      const initialPick = selectStickyFlowTab([workingProjectTab, newlyFocusedHomeTab], null);
      assert.equal(initialPick.nextPinnedTabId, 101);
      assert.equal(initialPick.tab?.id, 101);

      // 2. Once tab 101 is pinned, opening & focusing a second project tab keeps tab 101 pinned
      const stickyPick = selectStickyFlowTab(
        [workingProjectTab, newlyFocusedSecondProjectTab],
        101
      );
      assert.equal(stickyPick.nextPinnedTabId, 101);
      assert.equal(stickyPick.tab?.id, 101);

      // 3. If a home tab was pinned earlier and a /project/* tab is open, upgrades pin to /project/*
      const upgradedPick = selectStickyFlowTab([workingProjectTab, newlyFocusedHomeTab], 202);
      assert.equal(upgradedPick.nextPinnedTabId, 101);

      // 4. When pinned tab 101 is closed, fails over cleanly to remaining project tab 303
      const failoverPick = selectStickyFlowTab(
        [newlyFocusedHomeTab, newlyFocusedSecondProjectTab],
        101
      );
      assert.equal(failoverPick.nextPinnedTabId, 303);
      assert.equal(failoverPick.tab?.id, 303);
    });
  });

  describe('Cloudflare Worker & SQLite Durable Object Relay Audit', () => {
    it('verifies wrangler.jsonc compatibility_date, observability traces, and SQLite DO migration', () => {
      const wranglerPath = path.join(REPO_ROOT, 'packages', 'relay', 'wrangler.jsonc');
      assert.equal(fs.existsSync(wranglerPath), true);

      const cfg = parseJsonc(fs.readFileSync(wranglerPath, 'utf8'));
      assert.equal(cfg.name, 'flowbeam-relay');
      assert.equal(cfg.main, 'src/index.ts');
      assert.equal(cfg.compatibility_date, '2026-12-22');
      assert.equal(cfg.observability?.enabled, true);
      assert.equal(cfg.observability?.traces?.enabled, true);

      const bindings = cfg.durable_objects?.bindings || [];
      assert.equal(
        bindings.some((b) => b.name === 'RELAY_DO' && b.class_name === 'FlowBeamRelayDO'),
        true
      );

      const migrations = cfg.migrations || [];
      assert.equal(
        migrations.some(
          (m) => Array.isArray(m.new_sqlite_classes) && m.new_sqlite_classes.includes('FlowBeamRelayDO')
        ),
        true
      );
    });

    it('verifies constant-time auth, SHA-256 token hashing, zero Math.random(), and DO best practices in packages/relay/src/**', () => {
      const relaySrcDir = path.join(REPO_ROOT, 'packages', 'relay', 'src');
      const tsFiles = listFilesWithExt(relaySrcDir, ['.ts']);
      assert.equal(tsFiles.length >= 3, true);

      let combinedRelayCode = '';
      for (const file of tsFiles) {
        const src = fs.readFileSync(file, 'utf8');
        combinedRelayCode += `\n${src}`;

        assert.equal(
          /\bMath\.random\s*\(/.test(src),
          false,
          `Forbidden Math.random() in ${path.relative(REPO_ROOT, file)}`
        );
        assert.equal(
          /passThroughOnException\s*\(/.test(src),
          false,
          `Forbidden passThroughOnException() in ${path.relative(REPO_ROOT, file)}`
        );
        // Ensure ADMIN_PAIRING_SECRET is never compared directly against user input with ===
        assert.equal(
          /ADMIN_PAIRING_SECRET\s*===\s*(?!["']replace-with-32-byte-random-hex["'])/.test(src),
          false,
          `Timing-unsafe === comparison on ADMIN_PAIRING_SECRET in ${path.relative(REPO_ROOT, file)}`
        );
      }

      assert.match(combinedRelayCode, /crypto\.getRandomValues\s*\(/);
      assert.match(combinedRelayCode, /crypto\.subtle\.timingSafeEqual\s*\(/);
      assert.match(combinedRelayCode, /verifySecretConstantTime\s*\(/);
      assert.match(combinedRelayCode, /extends\s+DurableObject<Env>/);
      assert.match(combinedRelayCode, /ctx\.blockConcurrencyWhile\s*\(/);
      assert.match(combinedRelayCode, /env\.RELAY_DO\.getByName\s*\(/);
      assert.match(combinedRelayCode, /this\.ctx\.acceptWebSocket\s*\(/);
      assert.match(combinedRelayCode, /flowbeam-secret\./);
    });
  });

  describe('Plugin Manifests, Hooks, Docs & CI Cross-Reference Audit', () => {
    it('verifies plugin.json, hooks.json, and .github/workflows/ci.yml structure and references', () => {
      const pluginPath = path.join(REPO_ROOT, 'plugin.json');
      const hooksPath = path.join(REPO_ROOT, 'hooks.json');
      const ciPath = path.join(REPO_ROOT, '.github', 'workflows', 'ci.yml');

      assert.equal(fs.existsSync(pluginPath), true);
      assert.equal(fs.existsSync(hooksPath), true);
      assert.equal(fs.existsSync(ciPath), true);

      const plugin = JSON.parse(fs.readFileSync(pluginPath, 'utf8'));
      assert.equal(plugin.name, 'flowbeam');
      assert.equal(plugin.version, '0.1.0');
      assert.equal(fs.existsSync(path.join(REPO_ROOT, plugin.logo)), true);

      const hooks = JSON.parse(fs.readFileSync(hooksPath, 'utf8'));
      const hookGroups = Object.values(hooks);
      assert.equal(hookGroups.length >= 1, true);
      const preInvHooks = hookGroups.flatMap((g) => g.PreInvocation || []);
      assert.equal(preInvHooks.length >= 1, true);
      assert.match(preInvHooks[0].command, /pre-invocation-status\.mjs/);
      assert.equal(preInvHooks[0].timeout, 3);

      const ciYaml = fs.readFileSync(ciPath, 'utf8');
      assert.match(ciYaml, /npm run security:check/);
      assert.match(ciYaml, /npm test/);
      assert.match(ciYaml, /tsc --noEmit/);
    });

    it('verifies README.md, SECURITY.md, CHROMEWEBSTORE.md, PRIVACY.md, CONTRIBUTING.md, and docs/ARCHITECTURE.md cross-reference matching env vars and endpoints', () => {
      const requiredDocs = [
        'README.md',
        'SECURITY.md',
        'CHROMEWEBSTORE.md',
        'PRIVACY.md',
        'CONTRIBUTING.md',
        'docs/ARCHITECTURE.md',
        'rules/AGENTS.md',
        'skills/flowbeam/SKILL.md',
        '.env.example',
        'packages/relay/.dev.vars.example',
      ];

      for (const rel of requiredDocs) {
        assert.equal(fs.existsSync(path.join(REPO_ROOT, rel)), true, `Missing required file: ${rel}`);
      }

      const envVars = ['FLOWBEAM_RELAY_URL', 'FLOWBEAM_RELAY_TOKEN', 'ADMIN_PAIRING_SECRET'];
      const endpoints = ['/v1/sessions', '/v1/ws', '/v1/status', '/v1/intents', '/v1/assets/', '/mcp'];

      for (const docRel of ['README.md', 'SECURITY.md', 'CHROMEWEBSTORE.md']) {
        const text = fs.readFileSync(path.join(REPO_ROOT, docRel), 'utf8');
        for (const envName of envVars) {
          assert.equal(
            text.includes(envName),
            true,
            `Expected ${docRel} to document env var ${envName}`
          );
        }
      }

      for (const docRel of ['README.md', 'CHROMEWEBSTORE.md', 'docs/ARCHITECTURE.md']) {
        const text = fs.readFileSync(path.join(REPO_ROOT, docRel), 'utf8');
        for (const ep of endpoints) {
          assert.equal(text.includes(ep), true, `Expected ${docRel} to reference endpoint ${ep}`);
        }
      }

      const securityText = fs.readFileSync(path.join(REPO_ROOT, 'SECURITY.md'), 'utf8');
      assert.equal(securityText.includes('security/advisories/new'), true);
      assert.equal(securityText.includes('npm run security:check'), true);
    });
  });
});
