import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import { runSecurityCheck } from '../scripts/security-check.mjs';

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url));

function makeFixtureDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'flowbeam-sec-test-'));
  t.after(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });
  return dir;
}

describe('FlowBeam Deterministic Security & Privacy Gate (scripts/security-check.mjs)', () => {
  it('passes cleanly on an isolated clean fixture workspace with example placeholders', (t) => {
    const dir = makeFixtureDir(t);
    fs.writeFileSync(
      path.join(dir, '.env.example'),
      'FLOWBEAM_RELAY_URL=https://flowbeam-relay.example.workers.dev\nFLOWBEAM_RELAY_TOKEN=replace-me\n'
    );
    fs.writeFileSync(
      path.join(dir, 'README.md'),
      'Contact team@example.com or deploy from /home/user/flowbeam.\n'
    );

    const res = runSecurityCheck(dir);
    assert.equal(res.ok, true, `Unexpected findings: ${res.findings.join('; ')}`);
    assert.deepEqual(res.findings, []);
  });

  it('catches leaked API keys, live session tokens, and unencrypted .env / .dev.vars files', (t) => {
    const dir = makeFixtureDir(t);
    const fakeGoogleKey = 'AIza' + 'X'.repeat(35);
    const fakeSessionTok = 'fbm_' + 'sess_' + 'a1'.repeat(24);
    const fakeSkKey = 'sk-' + 'live-' + 'Z'.repeat(28);

    fs.writeFileSync(
      path.join(dir, 'config.js'),
      `export const k1 = "${fakeGoogleKey}";\nexport const k2 = "${fakeSessionTok}";\nexport const k3 = "${fakeSkKey}";\n`
    );
    fs.writeFileSync(path.join(dir, '.env'), 'SECRET=1\n');
    fs.writeFileSync(path.join(dir, '.dev.vars'), 'ADMIN_PAIRING_SECRET=abc\n');

    const res = runSecurityCheck(dir);
    assert.equal(res.ok, false);
    assert.equal(res.findings.some((f) => f.includes('google_api_key')), true);
    assert.equal(res.findings.some((f) => f.includes('flowbeam_live_token')), true);
    assert.equal(res.findings.some((f) => f.includes('sk_api_key')), true);
    assert.equal(res.findings.some((f) => f.includes('[.env]')), true);
    assert.equal(res.findings.some((f) => f.includes('[.dev.vars]')), true);
  });

  it('catches personal email addresses and local workstation paths', (t) => {
    const dir = makeFixtureDir(t);
    const personalEmail = ['alice.dev', 'private-corp.tld'].join('@');
    const localLinuxPath = ['', 'home', 'alice', 'workspace', 'flowbeam'].join('/');
    const localMacPath = ['', 'Users', 'bob', 'Desktop', 'keys'].join('/');

    fs.writeFileSync(
      path.join(dir, 'notes.md'),
      `Maintainer: ${personalEmail}\nPath1: ${localLinuxPath}\nPath2: ${localMacPath}\n`
    );

    const res = runSecurityCheck(dir);
    assert.equal(res.ok, false);
    assert.equal(res.findings.some((f) => f.includes('Non-placeholder email')), true);
    assert.equal(res.findings.some((f) => f.includes('Local Linux')), true);
    assert.equal(res.findings.some((f) => f.includes('Local macOS')), true);
  });

  it('catches forbidden credential/cookie exfiltration and dynamic eval surfaces in executable code', (t) => {
    const dir = makeFixtureDir(t);
    const docCookie = ['document', 'cookie'].join('.');
    const chrCookies = ['chrome', 'cookies'].join('.');
    const authOrigin = ['accounts', 'google', 'com'].join('.');
    const dynEval = ['ev', 'al('].join('') + '"1+1")';

    fs.writeFileSync(
      path.join(dir, 'rogue.mjs'),
      `const c = ${docCookie};\nconst api = ${chrCookies};\nconst u = "https://${authOrigin}";\n${dynEval};\n`
    );

    const res = runSecurityCheck(dir);
    assert.equal(res.ok, false);
    assert.equal(res.findings.some((f) => f.includes('document.cookie')), true);
    assert.equal(res.findings.some((f) => f.includes('chrome.cookies')), true);
    assert.equal(res.findings.some((f) => f.includes('auth origin')), true);
    assert.equal(res.findings.some((f) => f.includes('Unsafe')), true);
  });

  it('catches MV3 <all_urls>, forbidden permissions, missing icon files, and inline HTML scripts', (t) => {
    const dir = makeFixtureDir(t);
    const extDir = path.join(dir, 'packages', 'extension');
    const popupDir = path.join(extDir, 'popup');
    fs.mkdirSync(popupDir, { recursive: true });

    const allUrls = ['<all_', 'urls>'].join('');
    fs.writeFileSync(
      path.join(extDir, 'manifest.json'),
      JSON.stringify(
        {
          manifest_version: 3,
          name: 'Bad Fixture Extension',
          version: '0.1.0',
          permissions: ['storage', 'cookies', 'debugger'],
          host_permissions: [allUrls, 'https://flow.google.com/*'],
          icons: {
            16: 'icons/missing-16.png',
          },
        },
        null,
        2
      )
    );

    const inlineScriptTag = ['<scr', 'ipt>console.log(1)</scr', 'ipt>'].join('');
    const inlineHandler = '<button onclick="doWork()">Run</button>';
    fs.writeFileSync(
      path.join(popupDir, 'popup.html'),
      `<!doctype html><html><body>${inlineHandler}${inlineScriptTag}</body></html>`
    );

    const res = runSecurityCheck(dir);
    assert.equal(res.ok, false);
    assert.equal(res.findings.some((f) => f.includes('Forbidden sensitive permission "cookies"')), true);
    assert.equal(res.findings.some((f) => f.includes('Forbidden sensitive permission "debugger"')), true);
    assert.equal(res.findings.some((f) => f.includes(`Broad host_permission "${allUrls}"`)), true);
    assert.equal(res.findings.some((f) => f.includes('Missing referenced 16px icon file')), true);
    assert.equal(res.findings.some((f) => f.includes('Inline <script> tag')), true);
    assert.equal(res.findings.some((f) => f.includes('Inline event handler')), true);
  });

  it('catches LLM Co-Authored-By and Generated-by attributions in both files and git history', (t) => {
    const dir = makeFixtureDir(t);
    const coAuthorTrailer = ['Co-Authored', '-By: ', 'Cla', 'ude <noreply@example.com>'].join('');
    const generatedByLine = ['Generated', ' by ', 'Gem', 'ini'].join('');

    fs.writeFileSync(path.join(dir, 'doc.md'), `Notes\n\n${generatedByLine}\n`);

    execFileSync('git', ['init', '-q'], { cwd: dir });
    execFileSync('git', ['config', 'user.name', 'Test Maintainer'], { cwd: dir });
    execFileSync('git', ['config', 'user.email', 'maintainer@users.noreply.github.com'], { cwd: dir });
    execFileSync('git', ['add', 'doc.md'], { cwd: dir });
    execFileSync('git', ['commit', '-q', '-m', `feat: test\n\n${coAuthorTrailer}`], { cwd: dir });

    const res = runSecurityCheck(dir);
    assert.equal(res.ok, false);
    assert.equal(res.findings.some((f) => f.includes('[doc.md]') && f.includes('authorship attribution')), true);
    assert.equal(res.findings.some((f) => f.startsWith('[git:') && f.includes('Co-Authored-By')), true);
  });

  it('passes cleanly on the real FlowBeam repository', () => {
    const res = runSecurityCheck(REPO_ROOT);
    assert.equal(
      res.ok,
      true,
      `Real repository failed security gate:\n${res.findings.map((f) => `  - ${f}`).join('\n')}`
    );
    assert.equal(res.filesScanned >= 5, true);
  });
});
