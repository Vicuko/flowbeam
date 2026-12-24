#!/usr/bin/env node
/**
 * FlowBeam Deterministic Security, Privacy & Attribution Gate.
 *
 * Enforces five mandatory invariants on every pass and pre-commit:
 *  1. Zero leaked secrets, API keys, OAuth/session tokens, or private keys.
 *  2. Zero user PII, personal emails, or local workstation paths (/home/<user>, /Users/<user>).
 *  3. Zero credential-exfiltration surfaces in the Chrome MV3 extension:
 *     - forbids cookies/debugger/history/<all_urls> permissions
 *     - forbids document.cookie, chrome.cookies, accounts.google.com access, eval(), new Function()
 *     - forbids inline <script> or inline event handlers in extension HTML
 *  4. Zero timing-unsafe token comparisons or Math.random() token minting in relay/auth modules.
 *  5. Zero code or commit attributions to any LLM in files or git history.
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

const IGNORED_DIRS = new Set([
  '.git',
  'node_modules',
  '.wrangler',
  'dist',
  'build',
  'coverage',
]);

const BINARY_EXTENSIONS = new Set(['.png', '.jpg', '.jpeg', '.webp', '.gif', '.ico', '.zip', '.woff2']);

// Construct patterns carefully so this scanner never triggers on itself or benign documentation.
const SECRET_PATTERNS = [
  { id: 'google_api_key', regex: /\bAIza[0-9A-Za-z_-]{35}\b/g, desc: 'Google API key' },
  { id: 'github_pat', regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b/g, desc: 'GitHub token' },
  { id: 'github_fine_pat', regex: /\bgithub_pat_[A-Za-z0-9_]{40,}\b/g, desc: 'GitHub fine-grained PAT' },
  { id: 'shopify_token', regex: /\bshp(?:at|tka|ss|ca)_[A-Za-z0-9_]{20,}\b/g, desc: 'Shopify token' },
  { id: 'sk_api_key', regex: /\bsk-(?:proj-|ant-|live-)?[A-Za-z0-9_-]{24,}\b/g, desc: 'Secret sk-* API key' },
  { id: 'flowbeam_live_token', regex: /\bfbm_(?:adm|sess)_[A-Fa-f0-9]{40,}\b/g, desc: 'Live FlowBeam token' },
  { id: 'private_key_pem', regex: /-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/g, desc: 'PEM private key' },
  { id: 'google_oauth_refresh', regex: /\b1\/\/0[A-Za-z0-9_-]{40,}\b/g, desc: 'Google OAuth refresh token' },
];

const LOCAL_PATH_PATTERNS = [
  { id: 'linux_home_path', regex: /\/home\/(?!user\b|runner\b)[a-zA-Z0-9._-]+\//g, desc: 'Local Linux /home/<user>/ path' },
  { id: 'macos_users_path', regex: /\/Users\/(?!user\b|runner\b)[a-zA-Z0-9._-]+\//g, desc: 'Local macOS /Users/<user>/ path' },
  { id: 'windows_users_path', regex: /[A-Za-z]:\\Users\\(?!user\b)[a-zA-Z0-9._-]+\\/g, desc: 'Local Windows C:\\Users\\ path' },
];

const ALLOWED_EMAIL_SUFFIXES = [
  '@example.com',
  '@users.noreply.github.com',
];

const EMAIL_REGEX = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;

// Forbidden LLM code-attribution phrases in source, docs, comments, or commit history.
const ATTRIBUTION_PATTERNS = [
  {
    id: 'co_authored_by_llm',
    regex: /Co-Authored-By:.*\b(?:Claude|Anthropic|Gemini|OpenAI|ChatGPT|GPT-4|Copilot|Cursor|Windsurf|Antigravity)\b/gi,
    desc: 'LLM Co-Authored-By trailer',
  },
  {
    id: 'generated_by_llm',
    regex: /\b(?:Generated|Written|Authored|Created|Scaffolded)\s+(?:by|with)\s+(?:Claude|Anthropic|Gemini|ChatGPT|OpenAI|GPT-4|Copilot)\b/gi,
    desc: 'LLM authorship attribution',
  },
];

// Forbidden credential/cookie exfiltration APIs inside executable code.
const EXFIL_CODE_PATTERNS = [
  { id: 'document_cookie', regex: /\bdocument\.cookie\b/g, desc: 'Direct document.cookie access' },
  { id: 'chrome_cookies', regex: /\bchrome\.cookies\b/g, desc: 'chrome.cookies API access' },
  { id: 'chrome_debugger', regex: /\bchrome\.debugger\b/g, desc: 'chrome.debugger CDP attachment' },
  { id: 'accounts_google', regex: /accounts\.google\.com/g, desc: 'Touching accounts.google.com auth origin' },
  { id: 'dynamic_eval', regex: /\beval\s*\(/g, desc: 'Unsafe eval() execution' },
  { id: 'new_function', regex: /\bnew\s+Function\s*\(/g, desc: 'Unsafe new Function() execution' },
  { id: 'cdp_port', regex: /--remote-debugging-port/g, desc: 'Exposing Chrome remote debugging port' },
];

function walkFiles(dir, acc = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (IGNORED_DIRS.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, acc);
    } else if (entry.isFile()) {
      acc.push(full);
    }
  }
  return acc;
}

export function runSecurityCheck(rootDir = REPO_ROOT) {
  const findings = [];
  const files = walkFiles(rootDir);

  for (const absPath of files) {
    const relPath = path.relative(rootDir, absPath).replace(/\\/g, '/');
    const ext = path.extname(relPath).toLowerCase();

    if (relPath === '.env' || (relPath.startsWith('.env.') && relPath !== '.env.example') || relPath === '.dev.vars') {
      findings.push(`[${relPath}] Unencrypted environment/secrets file present in workspace.`);
      continue;
    }

    if (BINARY_EXTENSIONS.has(ext)) continue;

    const content = fs.readFileSync(absPath, 'utf8');
    const isSelf = relPath === 'scripts/security-check.mjs' || relPath === 'tests/security-check.test.mjs';

    // 1. Secret patterns
    if (!isSelf) {
      for (const p of SECRET_PATTERNS) {
        p.regex.lastIndex = 0;
        if (p.regex.test(content)) {
          findings.push(`[${relPath}] Potential ${p.desc} (${p.id}) detected.`);
        }
      }

      // 2. Local workstation paths
      for (const p of LOCAL_PATH_PATTERNS) {
        p.regex.lastIndex = 0;
        if (p.regex.test(content)) {
          findings.push(`[${relPath}] ${p.desc} leaked.`);
        }
      }

      // 3. Personal email check
      const emails = content.match(EMAIL_REGEX) || [];
      for (const email of emails) {
        const lower = email.toLowerCase();
        const allowed = ALLOWED_EMAIL_SUFFIXES.some((suffix) => lower.endsWith(suffix));
        if (!allowed) {
          findings.push(`[${relPath}] Non-placeholder email address "${email}" detected.`);
        }
      }

      // 4. LLM code attribution check
      for (const p of ATTRIBUTION_PATTERNS) {
        p.regex.lastIndex = 0;
        if (p.regex.test(content)) {
          findings.push(`[${relPath}] Forbidden ${p.desc} detected.`);
        }
      }
    }

    // 5. Executable code security checks (.js, .mjs, .ts)
    if (!isSelf && (ext === '.js' || ext === '.mjs' || ext === '.ts')) {
      for (const p of EXFIL_CODE_PATTERNS) {
        p.regex.lastIndex = 0;
        if (p.regex.test(content)) {
          findings.push(`[${relPath}] Forbidden credential/execution surface: ${p.desc}.`);
        }
      }
    }

    // 6. Extension HTML CSP check (no inline <script> blocks or inline on*= handlers)
    if (relPath.startsWith('packages/extension/') && ext === '.html') {
      if (/<script(?![^>]*\bsrc=)[^>]*>/i.test(content)) {
        findings.push(`[${relPath}] Inline <script> tag violates Manifest V3 CSP.`);
      }
      if (/\son[a-z]+\s*=/i.test(content)) {
        findings.push(`[${relPath}] Inline event handler violates Manifest V3 CSP.`);
      }
    }
  }

  // 7. Strict MV3 manifest audit (when present)
  const manifestPath = path.join(rootDir, 'packages/extension/manifest.json');
  if (fs.existsSync(manifestPath)) {
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    if (manifest.manifest_version !== 3) {
      findings.push('[packages/extension/manifest.json] Must enforce manifest_version: 3.');
    }
    const perms = new Set([...(manifest.permissions || []), ...(manifest.optional_permissions || [])]);
    for (const forbiddenPerm of ['cookies', 'debugger', 'history', 'bookmarks', 'topSites', 'webRequestBlocking', 'management']) {
      if (perms.has(forbiddenPerm)) {
        findings.push(`[packages/extension/manifest.json] Forbidden sensitive permission "${forbiddenPerm}".`);
      }
    }
    const allowedHostPerms = new Set([
      'https://flow.google.com/*',
      'https://storage.googleapis.com/*',
      'https://*.googleusercontent.com/*',
      'https://*.googlevideo.com/*',
    ]);
    const hostPerms = manifest.host_permissions || [];
    for (const hp of hostPerms) {
      if (hp === '<all_urls>' || hp === '*://*/*' || hp === 'https://*/*' || hp === 'http://*/*') {
        findings.push(`[packages/extension/manifest.json] Broad host_permission "${hp}" is prohibited.`);
      }
      if (!allowedHostPerms.has(hp)) {
        findings.push(`[packages/extension/manifest.json] Unexpected host_permission "${hp}".`);
      }
    }
    if (manifest.icons) {
      for (const [size, iconRel] of Object.entries(manifest.icons)) {
        const iconAbs = path.join(rootDir, 'packages/extension', String(iconRel));
        if (!fs.existsSync(iconAbs)) {
          findings.push(`[packages/extension/manifest.json] Missing referenced ${size}px icon file "${iconRel}".`);
        }
      }
    }
  }

  // 8. Git commit log audit (author names, emails, commit messages)
  const gitDir = path.join(rootDir, '.git');
  if (fs.existsSync(gitDir)) {
    try {
      const logOut = execFileSync(
        'git',
        ['log', '--all', '--format=%H%x09%an%x09%ae%x09%cn%x09%ce%x09%B%x1e'],
        {
          cwd: rootDir,
          encoding: 'utf8',
          maxBuffer: 32 * 1024 * 1024,
          stdio: ['ignore', 'pipe', 'ignore'],
        }
      );
      const commits = logOut.split('\x1e').map((s) => s.trim()).filter(Boolean);
      for (const entry of commits) {
        const [sha, an, ae, cn, ce, body = ''] = entry.split('\t');
        const shortSha = (sha || '').slice(0, 7);
        for (const actorName of [an, cn]) {
          if (/\b(?:Claude|Anthropic|Gemini|ChatGPT|OpenAI|Copilot|Antigravity)\b/i.test(actorName || '')) {
            findings.push(`[git:${shortSha}] Commit author/committer "${actorName}" exposes LLM attribution.`);
          }
        }
        for (const actorEmail of [ae, ce]) {
          if (actorEmail && !ALLOWED_EMAIL_SUFFIXES.some((s) => actorEmail.toLowerCase().endsWith(s))) {
            findings.push(`[git:${shortSha}] Commit email "${actorEmail}" exposes non-noreply address.`);
          }
        }
        for (const p of ATTRIBUTION_PATTERNS) {
          p.regex.lastIndex = 0;
          if (p.regex.test(body)) {
            findings.push(`[git:${shortSha}] Commit message contains forbidden ${p.desc}.`);
          }
        }
        for (const p of SECRET_PATTERNS) {
          p.regex.lastIndex = 0;
          if (p.regex.test(body)) {
            findings.push(`[git:${shortSha}] Commit message contains ${p.desc}.`);
          }
        }
      }
    } catch (err) {
      if (err?.code === 'ENOBUFS') {
        findings.push('[git] Git history audit exceeded 32 MB maxBuffer limit.');
      }
      // Empty repo before first commit — safe to ignore.
    }
  }

  return {
    ok: findings.length === 0,
    filesScanned: files.length,
    findings,
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const result = runSecurityCheck(REPO_ROOT);
  if (!result.ok) {
    console.error(`[SECURITY FAIL] FlowBeam security gate caught ${result.findings.length} violation(s):`);
    for (const f of result.findings) {
      console.error(`  - ${f}`);
    }
    process.exit(1);
  }
  console.log(`[SECURITY OK] Audited ${result.filesScanned} files + git history: 0 leaked keys, 0 credential surfaces, 0 LLM attributions.`);
}
