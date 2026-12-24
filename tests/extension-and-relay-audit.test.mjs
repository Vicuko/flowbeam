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

    it('enforces exact version sync across manifest, service worker, content script, popup, and CWS docs plus fail-closed asset attachment & image tile guards', () => {
      const manifest = JSON.parse(
        fs.readFileSync(path.join(REPO_ROOT, 'packages', 'extension', 'manifest.json'), 'utf8')
      );
      assert.match(manifest.version, /^\d+\.\d+\.\d+$/);
      const escapedVer = manifest.version.replace(/\./g, '\\.');

      const swSrc = fs.readFileSync(
        path.join(REPO_ROOT, 'packages', 'extension', 'service-worker.js'),
        'utf8'
      );
      const contentSrc = fs.readFileSync(
        path.join(REPO_ROOT, 'packages', 'extension', 'content-script.js'),
        'utf8'
      );
      const popupSrc = fs.readFileSync(
        path.join(REPO_ROOT, 'packages', 'extension', 'popup', 'popup.js'),
        'utf8'
      );
      const cwsDoc = fs.readFileSync(path.join(REPO_ROOT, 'CHROMEWEBSTORE.md'), 'utf8');

      assert.match(swSrc, new RegExp(`const SW_BUILD = '${escapedVer}';`));
      assert.match(contentSrc, new RegExp(`const CONTENT_BUILD = '${escapedVer}';`));
      assert.match(popupSrc, new RegExp(`const POPUP_BUILD = '${escapedVer}';`));
      assert.equal(cwsDoc.includes(`| \`${manifest.version}\` |`), true);

      for (const token of [
        'attachProjectAssetsToComposer',
        'START_FRAME_NOT_FOUND',
        'REFERENCE_ASSET_NOT_FOUND',
        'ASSET_ATTACHMENT_FAILED',
        'isCanvasGridElement',
        'readDirectImageUrl',
        'flow-image-tile',
        'flow-collection-tile',
      ]) {
        assert.equal(
          contentSrc.includes(token),
          true,
          `Expected packages/extension/content-script.js to implement ${token}`
        );
      }
      assert.equal(swSrc.includes("op === 'confirm_slash'"), true);
    });

    it('executes attachProjectAssetsToComposer in content-script.js: attaches via tile controls & composer picker, and fails closed when missing or unattached', async (t) => {
      class MockElement {
        constructor(tagName = 'div', attrs = {}) {
          this.tagName = String(tagName).toUpperCase();
          this.attributes = new Map();
          this.children = [];
          this.parentElement = null;
          this.parentNode = null;
          this._text = '';
          this.disabled = false;
          this.scrollTop = 0;
          this.scrollHeight = 600;
          this.clientHeight = 600;
          this._listeners = new Map();
          for (const [k, v] of Object.entries(attrs)) {
            this.setAttribute(k, v);
          }
          const self = this;
          this.classList = {
            contains(cls) {
              return (self.getAttribute('class') || '').split(/\s+/).filter(Boolean).includes(cls);
            },
            add(cls) {
              const set = new Set((self.getAttribute('class') || '').split(/\s+/).filter(Boolean));
              set.add(cls);
              self.setAttribute('class', [...set].join(' '));
            },
          };
        }

        get id() {
          return this.getAttribute('id') || '';
        }

        get src() {
          return this.getAttribute('src') || '';
        }

        get currentSrc() {
          return this.src;
        }

        get alt() {
          return this.getAttribute('alt') || '';
        }

        get textContent() {
          if (this.children.length === 0) return this._text;
          return this._text + this.children.map((c) => c.textContent).join('');
        }

        set textContent(val) {
          this.children = [];
          this._text = String(val ?? '');
        }

        get innerText() {
          return this.textContent;
        }

        get nextSibling() {
          if (!this.parentElement) return null;
          const idx = this.parentElement.children.indexOf(this);
          return idx >= 0 && idx + 1 < this.parentElement.children.length
            ? this.parentElement.children[idx + 1]
            : null;
        }

        setAttribute(name, value) {
          this.attributes.set(String(name).toLowerCase(), String(value));
        }

        getAttribute(name) {
          const k = String(name).toLowerCase();
          return this.attributes.has(k) ? this.attributes.get(k) : null;
        }

        hasAttribute(name) {
          return this.attributes.has(String(name).toLowerCase());
        }

        appendChild(child) {
          if (child.parentElement) {
            child.remove();
          }
          child.parentElement = this;
          child.parentNode = this;
          this.children.push(child);
          return child;
        }

        replaceChildren(...nodes) {
          this.children = [];
          this._text = '';
          for (const n of nodes) {
            this.appendChild(n);
          }
        }

        remove() {
          if (!this.parentElement) return;
          const idx = this.parentElement.children.indexOf(this);
          if (idx !== -1) this.parentElement.children.splice(idx, 1);
          this.parentElement = null;
          this.parentNode = null;
        }

        contains(other) {
          let cur = other;
          while (cur) {
            if (cur === this) return true;
            cur = cur.parentElement;
          }
          return false;
        }

        cloneNode(deep = false) {
          const copy = new MockElement(this.tagName);
          for (const [k, v] of this.attributes.entries()) copy.setAttribute(k, v);
          copy._text = this._text;
          if (deep) {
            for (const c of this.children) copy.appendChild(c.cloneNode(true));
          }
          return copy;
        }

        getBoundingClientRect() {
          return { left: 40, top: 40, right: 240, bottom: 200, width: 200, height: 160 };
        }

        scrollIntoView() {}
        focus() {}
        blur() {}

        addEventListener(type, fn) {
          const list = this._listeners.get(type) || [];
          list.push(fn);
          this._listeners.set(type, list);
        }

        dispatchEvent(ev) {
          const list = this._listeners.get(ev?.type) || [];
          for (const fn of list) fn.call(this, ev);
          return true;
        }

        click() {
          this.dispatchEvent({ type: 'click', target: this });
        }

        matches(selectorList) {
          return matchesSelectorList(this, selectorList);
        }

        closest(selectorList) {
          let cur = this;
          while (cur && cur instanceof MockElement) {
            if (cur.matches(selectorList)) return cur;
            cur = cur.parentElement;
          }
          return null;
        }

        querySelectorAll(selectorList) {
          const out = [];
          const visit = (node) => {
            for (const child of node.children) {
              if (child instanceof MockElement) {
                if (child.matches(selectorList)) out.push(child);
                visit(child);
              }
            }
          };
          visit(this);
          return out;
        }

        querySelector(selectorList) {
          return this.querySelectorAll(selectorList)[0] || null;
        }
      }

      function splitTopLevelCommas(sel) {
        const parts = [];
        let depth = 0;
        let quote = '';
        let cur = '';
        for (const ch of String(sel || '')) {
          if (quote) {
            if (ch === quote) quote = '';
            cur += ch;
          } else if (ch === '"' || ch === "'") {
            quote = ch;
            cur += ch;
          } else if (ch === '[') {
            depth += 1;
            cur += ch;
          } else if (ch === ']') {
            depth = Math.max(0, depth - 1);
            cur += ch;
          } else if (ch === ',' && depth === 0) {
            if (cur.trim()) parts.push(cur.trim());
            cur = '';
          } else {
            cur += ch;
          }
        }
        if (cur.trim()) parts.push(cur.trim());
        return parts;
      }

      function splitDescendantTokens(compound) {
        const tokens = [];
        let depth = 0;
        let quote = '';
        let cur = '';
        for (const ch of compound) {
          if (quote) {
            if (ch === quote) quote = '';
            cur += ch;
          } else if (ch === '"' || ch === "'") {
            quote = ch;
            cur += ch;
          } else if (ch === '[') {
            depth += 1;
            cur += ch;
          } else if (ch === ']') {
            depth = Math.max(0, depth - 1);
            cur += ch;
          } else if (/\s/.test(ch) && depth === 0) {
            if (cur) {
              tokens.push(cur);
              cur = '';
            }
          } else {
            cur += ch;
          }
        }
        if (cur) tokens.push(cur);
        return tokens;
      }

      function matchesSimpleSelector(el, token) {
        let rest = token;
        const attrBlocks = [];
        rest = rest.replace(/\[([^\]]+)\]/g, (_, inner) => {
          attrBlocks.push(inner.trim());
          return '';
        });

        const idMatches = [...rest.matchAll(/#([A-Za-z0-9_-]+)/g)].map((m) => m[1]);
        rest = rest.replace(/#[A-Za-z0-9_-]+/g, '');
        const classMatches = [...rest.matchAll(/\.([A-Za-z0-9_-]+)/g)].map((m) => m[1]);
        rest = rest.replace(/\.[A-Za-z0-9_-]+/g, '');
        const tag = rest.trim();

        if (tag && tag !== '*' && el.tagName !== tag.toUpperCase()) return false;
        for (const id of idMatches) {
          if (el.id !== id) return false;
        }
        for (const cls of classMatches) {
          if (!el.classList.contains(cls)) return false;
        }
        for (const block of attrBlocks) {
          const m = /^([A-Za-z0-9_:-]+)(?:\s*([*^$]?=)\s*(?:"([^"]*)"|'([^']*)'|([^\s"']+))(?:\s+([iI]))?)?$/.exec(
            block
          );
          if (!m) return false;
          const attrName = m[1].toLowerCase();
          const op = m[2];
          const rawVal = m[3] ?? m[4] ?? m[5] ?? '';
          const ci = Boolean(m[6]);
          if (!el.hasAttribute(attrName)) return false;
          if (!op) continue;
          let actual = el.getAttribute(attrName) ?? '';
          let expected = rawVal;
          if (ci) {
            actual = actual.toLowerCase();
            expected = expected.toLowerCase();
          }
          if (op === '=' && actual !== expected) return false;
          if (op === '*=' && !actual.includes(expected)) return false;
          if (op === '^=' && !actual.startsWith(expected)) return false;
          if (op === '$=' && !actual.endsWith(expected)) return false;
        }
        return true;
      }

      function matchesCompoundSelector(el, compound) {
        const chain = splitDescendantTokens(compound);
        if (chain.length === 0) return false;
        if (!matchesSimpleSelector(el, chain[chain.length - 1])) return false;
        let cur = el.parentElement;
        for (let i = chain.length - 2; i >= 0; i -= 1) {
          while (cur && !matchesSimpleSelector(cur, chain[i])) {
            cur = cur.parentElement;
          }
          if (!cur) return false;
          cur = cur.parentElement;
        }
        return true;
      }

      function matchesSelectorList(el, selectorList) {
        return splitTopLevelCommas(selectorList).some((part) => matchesCompoundSelector(el, part));
      }

      // Save and restore globals
      const savedGlobals = {};
      const globalKeys = [
        '__FLOWBEAM_CONTENT_BUILD__',
        '__FLOWBEAM_CONTENT_SCRIPT_LOADED__',
        'Element',
        'HTMLTextAreaElement',
        'HTMLInputElement',
        'HTMLAnchorElement',
        'Event',
        'InputEvent',
        'KeyboardEvent',
        'MouseEvent',
        'PointerEvent',
        'FocusEvent',
        'document',
        'location',
        'chrome',
        'requestAnimationFrame',
        'getComputedStyle',
      ];
      for (const k of globalKeys) {
        savedGlobals[k] = Object.getOwnPropertyDescriptor(globalThis, k);
      }
      t.after(() => {
        for (const k of globalKeys) {
          if (savedGlobals[k]) {
            Object.defineProperty(globalThis, k, savedGlobals[k]);
          } else {
            delete globalThis[k];
          }
        }
      });

      class MockTextArea extends MockElement {}
      class MockInput extends MockElement {}
      class MockAnchor extends MockElement {}
      class MockBasicEvent {
        constructor(type, init = {}) {
          this.type = type;
          Object.assign(this, init);
        }
      }

      const docRoot = new MockElement('html');
      const body = docRoot.appendChild(new MockElement('body'));
      const header = body.appendChild(
        new MockElement('header', {
          'data-flow-account-alias': 'FLOW-01',
          'data-flow-plan-tier': 'ULTRA',
          'data-flow-credits-remaining': '1500',
          'data-flow-credits-allowance': '2500',
        })
      );
      void header;

      const main = body.appendChild(new MockElement('main'));
      const scroller = main.appendChild(new MockElement('div', { class: 'page-container' }));
      const composer = main.appendChild(
        new MockElement('div', { 'data-flow-composer': 'true', 'data-flow-credit-quote': '10' })
      );
      const chip = composer.appendChild(new MockElement('div', { class: 'direct-command-chip' }));
      chip.textContent = '/animate';
      const chipRemove = chip.appendChild(
        new MockElement('button', { 'aria-label': 'Remove command' })
      );
      chipRemove.textContent = 'close';

      const pmEditor = composer.appendChild(
        new MockElement('div', {
          class: 'ProseMirror',
          contenteditable: 'true',
          role: 'textbox',
          'data-placeholder': 'Type / for direct prompting',
        })
      );
      pmEditor.appendChild(new MockElement('p'));
      const attachmentStrip = composer.appendChild(new MockElement('div', { class: 'attachments' }));

      let registeredListener = null;
      const EXT_ID = 'abcdefghijklmnopabcdefghijklmnop';

      delete globalThis.__FLOWBEAM_CONTENT_BUILD__;
      globalThis.Element = MockElement;
      globalThis.HTMLTextAreaElement = MockTextArea;
      globalThis.HTMLInputElement = MockInput;
      globalThis.HTMLAnchorElement = MockAnchor;
      globalThis.Event = MockBasicEvent;
      globalThis.InputEvent = MockBasicEvent;
      globalThis.KeyboardEvent = MockBasicEvent;
      globalThis.MouseEvent = MockBasicEvent;
      globalThis.PointerEvent = MockBasicEvent;
      globalThis.FocusEvent = MockBasicEvent;
      globalThis.location = {
        origin: 'https://flow.google.com',
        pathname: '/fx/tools/flow/project/static-first-demo',
        href: 'https://flow.google.com/fx/tools/flow/project/static-first-demo',
      };
      globalThis.requestAnimationFrame = (cb) => setTimeout(cb, 0);
      globalThis.getComputedStyle = () => ({
        display: 'block',
        visibility: 'visible',
        opacity: '1',
        overflowY: 'auto',
      });
      globalThis.document = {
        body,
        documentElement: docRoot,
        activeElement: pmEditor,
        visibilityState: 'visible',
        hasFocus: () => true,
        createElement: (tag) => new MockElement(tag),
        createTextNode: (txt) => {
          const n = new MockElement('#text');
          n.textContent = txt;
          return n;
        },
        querySelectorAll: (sel) => docRoot.querySelectorAll(sel),
        querySelector: (sel) => docRoot.querySelector(sel),
      };
      globalThis.chrome = {
        runtime: {
          id: EXT_ID,
          sendMessage: (_msg, cb) => {
            if (typeof cb === 'function') cb({ ok: false, reason: 'mock_fallback' });
            return Promise.resolve({ ok: true });
          },
          onMessage: {
            addListener(fn) {
              registeredListener = fn;
            },
          },
        },
      };

      await import(`../packages/extension/content-script.js?test=${Date.now()}`);
      assert.equal(typeof registeredListener, 'function');

      const sendIntentToContent = (intent) =>
        new Promise((resolve) => {
          registeredListener(
            { target: 'FLOWBEAM_CONTENT', intent },
            { id: EXT_ID },
            (resp) => resolve(resp)
          );
        });

      // 1. Fail-closed START_FRAME_NOT_FOUND when startFrameAssetId is missing from project grid
      const missingStartRes = await sendIntentToContent({
        action: 'flow_quote',
        mediaType: 'video',
        prompt: 'Push in on espresso cup',
        model: 'Veo 3.1 - Lite',
        maxCredits: 20,
        startFrameAssetId: 'fbm_image_missing99',
      });
      assert.equal(missingStartRes.ok, false);
      assert.equal(missingStartRes.code, 'START_FRAME_NOT_FOUND');

      // Mount a start-frame tile WITH an "Animate" tile button, plus an inert tile WITHOUT attach controls
      const startTile = scroller.appendChild(
        new MockElement('flow-grid-tile-container', { 'data-asset-id': 'fbm_image_start01' })
      );
      startTile.appendChild(
        new MockElement('img', {
          src: 'https://lh3.googleusercontent.com/flow-assets/11111111-2222-3333-4444-555555555555',
          alt: 'Shot 1 static keyframe',
        })
      );
      const animateBtn = startTile.appendChild(
        new MockElement('button', { 'aria-label': 'Animate' })
      );
      animateBtn.addEventListener('click', () => {
        const attached = attachmentStrip.appendChild(
          new MockElement('div', {
            class: 'attachment-chip',
            'data-flow-attached-asset': 'fbm_image_start01',
          })
        );
        attached.appendChild(
          new MockElement('img', {
            src: 'https://lh3.googleusercontent.com/flow-assets/11111111-2222-3333-4444-555555555555',
          })
        );
        const rm = attached.appendChild(
          new MockElement('button', { 'aria-label': 'Remove start frame' })
        );
        rm.addEventListener('click', () => attached.remove());
      });

      // 2. Fail-closed REFERENCE_ASSET_NOT_FOUND when startFrame exists but referenceAssetIds entry is missing
      const missingRefRes = await sendIntentToContent({
        action: 'flow_quote',
        mediaType: 'video',
        prompt: 'Push in on espresso cup',
        model: 'Veo 3.1 - Lite',
        maxCredits: 20,
        startFrameAssetId: 'fbm_image_start01',
        referenceAssetIds: ['fbm_image_nonexistent'],
      });
      assert.equal(missingRefRes.ok, false);
      assert.equal(missingRefRes.code, 'REFERENCE_ASSET_NOT_FOUND');

      // 3. Fail-closed ASSET_ATTACHMENT_FAILED when tile exists on grid but UI fails to mount composer chip
      const inertTile = scroller.appendChild(
        new MockElement('flow-grid-tile-container', { 'data-asset-id': 'fbm_image_inert02' })
      );
      inertTile.appendChild(
        new MockElement('img', { src: 'https://lh3.googleusercontent.com/flow-assets/inert.png' })
      );
      const unattachedRes = await sendIntentToContent({
        action: 'flow_quote',
        mediaType: 'video',
        prompt: 'Push in on espresso cup',
        model: 'Veo 3.1 - Lite',
        maxCredits: 20,
        startFrameAssetId: 'fbm_image_inert02',
      });
      assert.equal(unattachedRes.ok, false);
      assert.equal(unattachedRes.code, 'ASSET_ATTACHMENT_FAILED');

      // 4. Composer "+" picker attachment for referenceAssetIds + tile button attachment for startFrameAssetId
      const refTile = scroller.appendChild(
        new MockElement('flow-grid-tile-container', { 'data-asset-id': 'fbm_image_refchar01' })
      );
      refTile.appendChild(
        new MockElement('img', {
          src: 'https://lh3.googleusercontent.com/flow-assets/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
          alt: 'Lead barista portrait anchor',
        })
      );

      const addIngredientBtn = composer.appendChild(
        new MockElement('button', { 'aria-label': 'Add ingredient' })
      );
      addIngredientBtn.textContent = '+';
      addIngredientBtn.addEventListener('click', () => {
        const overlay = body.appendChild(new MockElement('div', { class: 'cdk-overlay-pane' }));
        const opt = overlay.appendChild(
          new MockElement('button', {
            role: 'option',
            'data-asset-id': 'fbm_image_refchar01',
          })
        );
        opt.appendChild(
          new MockElement('img', {
            src: 'https://lh3.googleusercontent.com/flow-assets/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
          })
        );
        opt.addEventListener('click', () => {
          const refChip = attachmentStrip.appendChild(
            new MockElement('div', {
              class: 'ingredient-chip',
              'data-reference-asset-id': 'fbm_image_refchar01',
            })
          );
          const rm = refChip.appendChild(
            new MockElement('button', { 'aria-label': 'Remove ingredient' })
          );
          rm.addEventListener('click', () => refChip.remove());
          overlay.remove();
        });
      });

      const okQuoteRes = await sendIntentToContent({
        action: 'flow_quote',
        mediaType: 'video',
        prompt: 'Slow dolly shot as barista pours crema',
        model: 'Veo 3.1 - Lite',
        maxCredits: 20,
        startFrameAssetId: 'fbm_image_start01',
        referenceAssetIds: ['fbm_image_refchar01'],
      });
      assert.equal(okQuoteRes.ok, true, `Expected quote ok, got: ${JSON.stringify(okQuoteRes)}`);
      assert.equal(okQuoteRes.quotedCredits, 10);
      assert.equal(attachmentStrip.children.length, 2);
      assert.equal(
        attachmentStrip.children[0].getAttribute('data-flow-attached-asset'),
        'fbm_image_start01'
      );
      assert.equal(
        attachmentStrip.children[1].getAttribute('data-reference-asset-id'),
        'fbm_image_refchar01'
      );
      assert.match(pmEditor.textContent, /Slow dolly shot as barista pours crema/);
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
