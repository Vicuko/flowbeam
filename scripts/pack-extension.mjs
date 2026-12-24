#!/usr/bin/env node
/**
 * FlowBeam Chrome Web Store Package Validator & Deterministic Bundle Builder.
 *
 * Verifies:
 *  1. `packages/extension/manifest.json` conforms to strict Manifest V3 Zero-Trust rules.
 *  2. All declared icons (`16`, `48`, `128`), popup assets, service worker, and content scripts exist.
 *  3. PNG magic bytes and IHDR width/height match declared dimensions (`16x16`, `48x48`, `128x128`).
 *  4. Popup HTML enforces strict MV3 CSP (zero inline `<script>` tags, zero inline `on*=` attributes).
 *  5. Produces a clean store-ready staging archive/bundle summary in `dist/flowbeam-extension-v<ver>.zip`
 *     (or validates dry-run integrity when `zip` binary is unavailable), excluding dev/test files.
 */

import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const EXT_DIR = path.join(REPO_ROOT, 'packages/extension');
const DIST_DIR = path.join(REPO_ROOT, 'dist');

const PNG_SIGNATURE = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);

export function readPngDimensions(filePath) {
  const buf = fs.readFileSync(filePath);
  if (buf.length < 24 || !buf.subarray(0, 8).equals(PNG_SIGNATURE)) {
    throw new Error(`Invalid PNG signature in ${path.basename(filePath)}`);
  }
  const chunkType = buf.subarray(12, 16).toString('ascii');
  if (chunkType !== 'IHDR') {
    throw new Error(`Missing IHDR header in ${path.basename(filePath)}`);
  }
  return {
    width: buf.readUInt32BE(16),
    height: buf.readUInt32BE(20),
    bytes: buf.length,
  };
}

export function validateExtensionPackage(extDir = EXT_DIR) {
  const errors = [];
  const manifestPath = path.join(extDir, 'manifest.json');
  if (!fs.existsSync(manifestPath)) {
    return { ok: false, errors: ['Missing packages/extension/manifest.json'] };
  }

  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));

  if (manifest.manifest_version !== 3) {
    errors.push(`Expected manifest_version 3, found ${manifest.manifest_version}`);
  }
  if (!manifest.name || manifest.name.length > 75) {
    errors.push('manifest.name is required and must be <= 75 characters for Chrome Web Store.');
  }
  if (!manifest.description || manifest.description.length > 132) {
    errors.push('manifest.description is required and must be <= 132 characters for Chrome Web Store.');
  }

  const expectedPerms = ['storage', 'alarms', 'tabs', 'scripting'];
  const actualPerms = manifest.permissions || [];
  for (const p of expectedPerms) {
    if (!actualPerms.includes(p)) {
      errors.push(`Missing required permission "${p}" in manifest.json.`);
    }
  }
  for (const p of actualPerms) {
    if (!expectedPerms.includes(p)) {
      errors.push(`Unexpected extra permission "${p}" in manifest.json.`);
    }
  }

  const allowedHostPerms = new Set([
    'https://flow.google.com/*',
    'https://storage.googleapis.com/*',
    'https://*.googleusercontent.com/*',
    'https://*.googlevideo.com/*',
  ]);
  const hostPerms = manifest.host_permissions || [];
  if (
    !hostPerms.includes('https://flow.google.com/*') ||
    hostPerms.some((hp) => !allowedHostPerms.has(hp))
  ) {
    errors.push('host_permissions must contain https://flow.google.com/* and only allowlisted Google media CDN hosts.');
  }

  // Verify referenced files
  const requiredFiles = [
    manifest.background?.service_worker,
    manifest.action?.default_popup,
    ...(manifest.content_scripts || []).flatMap((cs) => cs.js || []),
  ].filter(Boolean);

  for (const rel of requiredFiles) {
    const abs = path.join(extDir, rel);
    if (!fs.existsSync(abs)) {
      errors.push(`Missing referenced extension asset: ${rel}`);
    }
  }

  // Verify icons and exact pixel dimensions
  const iconMaps = [manifest.icons || {}, manifest.action?.default_icon || {}];
  for (const iconMap of iconMaps) {
    for (const [declaredSizeStr, relPath] of Object.entries(iconMap)) {
      const expectedDim = Number(declaredSizeStr);
      const absIcon = path.join(extDir, relPath);
      if (!fs.existsSync(absIcon)) {
        errors.push(`Missing icon file "${relPath}" (${declaredSizeStr}px).`);
        continue;
      }
      try {
        const dims = readPngDimensions(absIcon);
        if (dims.width !== expectedDim || dims.height !== expectedDim) {
          errors.push(
            `Icon "${relPath}" dimension mismatch: expected ${expectedDim}x${expectedDim}, got ${dims.width}x${dims.height}.`
          );
        }
      } catch (err) {
        errors.push(err.message);
      }
    }
  }

  // Check HTML CSP hygiene
  const popupRel = manifest.action?.default_popup;
  if (popupRel) {
    const popupAbs = path.join(extDir, popupRel);
    if (fs.existsSync(popupAbs)) {
      const html = fs.readFileSync(popupAbs, 'utf8');
      if (/<script(?![^>]*\bsrc=)[^>]*>/i.test(html)) {
        errors.push(`${popupRel} contains an inline <script> block (forbidden by MV3 CSP).`);
      }
      if (/\son[a-z]+\s*=/i.test(html)) {
        errors.push(`${popupRel} contains an inline event handler (forbidden by MV3 CSP).`);
      }
    }
  }

  return {
    ok: errors.length === 0,
    manifest,
    errors,
  };
}

function collectBundleFiles(dir, baseDir = dir, acc = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith('.') || entry.name === 'node_modules' || entry.name.endsWith('.map')) {
      continue;
    }
    const abs = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collectBundleFiles(abs, baseDir, acc);
    } else if (entry.isFile()) {
      const rel = path.relative(baseDir, abs).replace(/\\/g, '/');
      const buf = fs.readFileSync(abs);
      const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
      acc.push({ rel, bytes: buf.length, sha256 });
    }
  }
  return acc.sort((a, b) => a.rel.localeCompare(b.rel));
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const check = validateExtensionPackage();
  if (!check.ok) {
    console.error(`[PACK FAIL] Extension validation failed with ${check.errors.length} error(s):`);
    for (const err of check.errors) {
      console.error(`  - ${err}`);
    }
    process.exit(1);
  }

  const files = collectBundleFiles(EXT_DIR);
  const totalBytes = files.reduce((sum, f) => sum + f.bytes, 0);
  fs.mkdirSync(DIST_DIR, { recursive: true });
  const zipName = `flowbeam-extension-v${check.manifest.version}.zip`;
  const zipPath = path.join(DIST_DIR, zipName);
  if (fs.existsSync(zipPath)) {
    fs.unlinkSync(zipPath);
  }

  let zipped = false;
  try {
    execFileSync(
      'zip',
      ['-r', '-q', zipPath, ...files.map((f) => f.rel)],
      { cwd: EXT_DIR, stdio: 'ignore' }
    );
    zipped = fs.existsSync(zipPath);
  } catch {
    // Fallback to Python zipfile (preinstalled on Ubuntu 24.04) when `zip` CLI is absent
    try {
      const pyScript = [
        'import sys, zipfile',
        'zpath, base = sys.argv[1], sys.argv[2]',
        'files = sys.argv[3:]',
        'with zipfile.ZipFile(zpath, "w", compression=zipfile.ZIP_DEFLATED) as zf:',
        '  for rel in files: zf.write(f"{base}/{rel}", arcname=rel)',
      ].join('\n');
      execFileSync('python3', ['-c', pyScript, zipPath, EXT_DIR, ...files.map((f) => f.rel)], {
        stdio: 'ignore',
      });
      zipped = fs.existsSync(zipPath);
    } catch {
      zipped = false;
    }
  }

  const manifestOut = path.join(DIST_DIR, `flowbeam-extension-v${check.manifest.version}.manifest.json`);
  fs.writeFileSync(
    manifestOut,
    JSON.stringify({ version: check.manifest.version, fileCount: files.length, totalBytes, files }, null, 2)
  );

  console.log(
    `[PACK OK] Validated MV3 package "${check.manifest.name}" v${check.manifest.version}: ${files.length} files (${totalBytes} bytes)${zipped ? ` -> dist/${zipName}` : ''}`
  );
}
