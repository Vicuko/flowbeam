/**
 * FlowBeam Content Script for `https://flow.google.com/*`.
 *
 * Security & Privacy Invariants:
 *  - Operates strictly inside `https://flow.google.com/*` via typed message intents.
 *  - Never touches browser cookies, web storage credentials, auth origins, or dynamic code execution.
 *  - Strips any `@` handle into an opaque `ACCT-XXX` alias before telemetry leaves the page context.
 *  - Never bypasses, clicks, or automates anti-bot challenges; pauses immediately for human action.
 *  - Batches all DOM reads and mutations inside `requestAnimationFrame` with cooperative yielding.
 */

(() => {
  const CONTENT_BUILD = '0.1.22';
  if (globalThis.__FLOWBEAM_CONTENT_BUILD__ === CONTENT_BUILD) {
    return;
  }
  globalThis.__FLOWBEAM_CONTENT_BUILD__ = CONTENT_BUILD;
  globalThis.__FLOWBEAM_CONTENT_SCRIPT_LOADED__ = true;

  const BATCH_SIZE = 20;
  const MAX_EXPORT_BYTES = 50 * 1024 * 1024;

  const EXPORT_TIER_LABELS = Object.freeze({
    '270p_gif': ['270p', 'animated gif', 'gif'],
    '720p_original': ['720p', 'original'],
    '1080p_upscaled': ['1080p', '1080p upscaled'],
    '4k_upscaled_paid': ['4k', '4k upscaled'],
  });

  let lastOverlayQuotedCredits = null;
  let lastDiscoveredModels = {};

  async function sleepMs(ms) {
    const clamped = Math.max(0, Math.floor(Number(ms) || 0));
    if (
      clamped > 0 &&
      typeof document !== 'undefined' &&
      document.visibilityState &&
      document.visibilityState !== 'visible' &&
      typeof chrome !== 'undefined' &&
      chrome.runtime &&
      typeof chrome.runtime.sendMessage === 'function'
    ) {
      try {
        await chrome.runtime.sendMessage({
          type: 'FLOW_CONTENT_SLEEP',
          ms: Math.min(5_000, clamped),
        });
        return;
      } catch {
        // Fallback to local timer in test harnesses or disconnected contexts
      }
    }
    await new Promise((resolve) => setTimeout(resolve, clamped));
  }

  function isAllowedFlowMediaUrl(parsedUrl, pageOrigin = globalThis.location.origin) {
    if (!(parsedUrl instanceof URL)) {
      return false;
    }
    if (parsedUrl.protocol === 'data:') {
      return /^data:image\/(?:png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=\s]+$/i.test(parsedUrl.href);
    }
    if (parsedUrl.protocol === 'blob:') {
      return parsedUrl.href.startsWith(`blob:${pageOrigin}/`);
    }
    if (parsedUrl.protocol === 'https:') {
      const host = parsedUrl.hostname.toLowerCase();
      return (
        host === 'flow.google.com' ||
        host.endsWith('.flow.google.com') ||
        host === 'labs.google' ||
        host.endsWith('.labs.google') ||
        host === 'flow-content.google' ||
        host.endsWith('.flow-content.google') ||
        host.endsWith('.googleusercontent.com') ||
        host.endsWith('.googleapis.com') ||
        host.endsWith('.googlevideo.com') ||
        host.endsWith('.ggpht.com') ||
        host.endsWith('.gstatic.com')
      );
    }
    return false;
  }

  function isElementVisibleInViewport(el, minWidth = 1, minHeight = 1) {
    if (!el || !(el instanceof Element)) {
      return false;
    }
    let cur = el;
    while (cur && cur instanceof Element) {
      if (cur.hasAttribute('hidden') || cur.getAttribute('aria-hidden') === 'true') {
        return false;
      }
      if (typeof globalThis.getComputedStyle === 'function') {
        const style = globalThis.getComputedStyle(cur);
        if (
          style.display === 'none' ||
          style.visibility === 'hidden' ||
          style.visibility === 'collapse' ||
          Number.parseFloat(style.opacity || '1') <= 0.05
        ) {
          return false;
        }
      }
      cur = cur.parentElement;
    }

    if (typeof el.getBoundingClientRect !== 'function') {
      return true;
    }
    const rect = el.getBoundingClientRect();
    if (rect.width < minWidth || rect.height < minHeight) {
      return false;
    }
    const vw = Number(globalThis.innerWidth) || 1920;
    const vh = Number(globalThis.innerHeight) || 1080;
    return rect.bottom > 0 && rect.right > 0 && rect.top < vh && rect.left < vw;
  }

  function nextAnimationFrame() {
    if (
      typeof document !== 'undefined' &&
      document.visibilityState &&
      document.visibilityState !== 'visible'
    ) {
      if (typeof MessageChannel === 'function') {
        return new Promise((resolve) => {
          const ch = new MessageChannel();
          ch.port1.onmessage = () => {
            ch.port1.close();
            resolve();
          };
          ch.port2.postMessage(null);
        });
      }
      return Promise.resolve();
    }
    return new Promise((resolve) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          resolve();
        }
      }, 50);
      if (typeof globalThis.requestAnimationFrame === 'function') {
        globalThis.requestAnimationFrame(() => {
          if (!settled) {
            settled = true;
            clearTimeout(timer);
            resolve();
          }
        });
      }
    });
  }

  async function yieldMainThread() {
    if (globalThis.scheduler && typeof globalThis.scheduler.yield === 'function') {
      await globalThis.scheduler.yield();
    } else {
      await nextAnimationFrame();
    }
  }

  async function mapElementsBatched(elements, mapper) {
    const list = Array.from(elements);
    const results = [];
    for (let i = 0; i < list.length; i += BATCH_SIZE) {
      await nextAnimationFrame();
      const slice = list.slice(i, i + BATCH_SIZE);
      for (let j = 0; j < slice.length; j += 1) {
        results.push(mapper(slice[j], i + j));
      }
      if (i + BATCH_SIZE < list.length) {
        await yieldMainThread();
      }
    }
    return results;
  }

  function maskAlias(rawText) {
    const cleaned = String(rawText ?? '').trim();
    if (!cleaned) return 'FLOW-USER';
    if (cleaned.includes('@')) {
      const prefix = cleaned.split('@')[0].replace(/[^A-Za-z0-9]/g, '').slice(0, 3).toUpperCase();
      return `ACCT-${prefix || 'USR'}`;
    }
    return cleaned.replace(/[^A-Za-z0-9_-]/g, '').slice(0, 24) || 'FLOW-USER';
  }

  function parseIntegerFromText(text) {
    if (!text) return null;
    const match = String(text).replace(/,/g, '').match(/\b(\d{1,7})\b/);
    if (!match) return null;
    const n = Number.parseInt(match[1], 10);
    return Number.isFinite(n) && n >= 0 ? n : null;
  }

  /**
   * Detects ONLY active, visible human-verification challenges (e.g., an open reCAPTCHA
   * challenge bframe modal >= 180x180 in the viewport), ignoring passive background
   * reCAPTCHA Enterprise v3 anchor badges (`.grecaptcha-badge` / `anchor` / hidden preloaded `bframe`)
   * that Google Flow embeds continuously on normal sessions.
   */
  function detectChallengeInDom() {
    const explicitHooks = document.querySelectorAll('[data-flow-captcha="true"], #captcha-form');
    for (const hook of explicitHooks) {
      if (!hook.hasAttribute('hidden') && hook.getAttribute('aria-hidden') !== 'true') {
        if (typeof hook.getBoundingClientRect !== 'function') {
          return true;
        }
        const style = typeof globalThis.getComputedStyle === 'function' ? globalThis.getComputedStyle(hook) : null;
        if (!style || (style.display !== 'none' && style.visibility !== 'hidden')) {
          return true;
        }
      }
    }

    const activeChallengeFrameSelectors = [
      'iframe[src*="recaptcha" i][src*="bframe" i]',
      'iframe[title*="recaptcha challenge" i]',
      'iframe[src*="hcaptcha" i][src*="challenge" i]',
      'iframe[src*="challenges.cloudflare.com" i]',
    ];
    for (const sel of activeChallengeFrameSelectors) {
      const frames = document.querySelectorAll(sel);
      for (const frame of frames) {
        if (frame.closest('.grecaptcha-badge')) {
          continue;
        }
        if (isElementVisibleInViewport(frame, 180, 180)) {
          return true;
        }
      }
    }

    const alertNodes = document.querySelectorAll('[role="alert"], [role="dialog"]');
    for (const node of alertNodes) {
      if (!isElementVisibleInViewport(node, 80, 32)) {
        continue;
      }
      const txt = (node.textContent || '').toLowerCase();
      if (
        txt.includes('verify you are human') ||
        txt.includes('unusual traffic from your computer') ||
        txt.includes('complete the security check')
      ) {
        return true;
      }
    }
    return false;
  }

  function detectLoginRequiredInDom() {
    if (document.querySelector('[data-flow-auth-state="signed_out"]')) {
      return true;
    }
    const hasWorkspace = Boolean(
      document.querySelector(
        '.settings-trigger-button, [contenteditable="true"], textarea, [data-flow-composer], [data-testid*="prompt" i], main [role="textbox"], a[href*="/project/"]'
      )
    );
    if (hasWorkspace) {
      return false;
    }
    const buttons = document.querySelectorAll('a, button');
    for (const btn of buttons) {
      const label = (btn.textContent || btn.getAttribute('aria-label') || '').trim().toLowerCase();
      if (label === 'sign in' || label === 'sign in with google' || label === 'log in') {
        return true;
      }
    }
    return false;
  }

  function detectHttp403Banner() {
    const alerts = document.querySelectorAll('[role="alert"], [data-flow-error], .error-toast, .snackbar, mat-snack-bar-container');
    for (const el of alerts) {
      const txt = (el.textContent || '').toLowerCase();
      if (
        txt.includes('403') ||
        txt.includes('rate limit') ||
        txt.includes('too many requests') ||
        txt.includes('permission denied')
      ) {
        return (el.textContent || '').trim().slice(0, 200);
      }
    }
    return null;
  }

  function extractAccountAndTier() {
    let accountAlias = 'FLOW-USER';
    const profileNode = document.querySelector(
      '[data-flow-account-alias], [aria-label*="Google Account" i], a[href*="SignOutOptions" i], [aria-label*="@" i], img[alt*="@" i], [data-account-label]'
    );
    if (profileNode) {
      const raw =
        profileNode.getAttribute('data-flow-account-alias') ||
        profileNode.getAttribute('data-account-label') ||
        profileNode.getAttribute('aria-label') ||
        profileNode.getAttribute('alt') ||
        profileNode.textContent ||
        '';
      const emailMatch = raw.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/);
      accountAlias = maskAlias(emailMatch ? emailMatch[0] : raw);
    }

    let planTier = 'UNKNOWN';
    const tierAttr = document.querySelector('[data-flow-plan-tier]')?.getAttribute('data-flow-plan-tier');
    if (tierAttr && ['ULTRA', 'PRO', 'FREE'].includes(tierAttr.toUpperCase())) {
      planTier = tierAttr.toUpperCase();
    } else {
      const chromeNodes = document.querySelectorAll(
        'header, nav, [data-flow-header], [aria-label*="Google Account" i], [aria-label*="AI Ultra" i], [aria-label*="AI Pro" i]'
      );
      let combinedHeader = '';
      for (const node of chromeNodes) {
        combinedHeader += ` ${node.getAttribute('aria-label') || ''} ${node.textContent || ''}`;
      }
      const headerText = combinedHeader.toUpperCase();
      if (headerText.includes('ULTRA')) planTier = 'ULTRA';
      else if (headerText.includes('AI PRO') || /\bPRO\b/.test(headerText)) planTier = 'PRO';
      else if (/\bFREE\b/.test(headerText)) planTier = 'FREE';
    }

    return { accountAlias, planTier };
  }

  function extractFlowCredits() {
    const explicitNode = document.querySelector('[data-flow-credits-remaining]');
    if (explicitNode) {
      const remaining = parseIntegerFromText(explicitNode.getAttribute('data-flow-credits-remaining'));
      const allowance = parseIntegerFromText(explicitNode.getAttribute('data-flow-credits-allowance'));
      return { remaining, monthlyAllowance: allowance };
    }

    const candidates = document.querySelectorAll(
      '[aria-label*="credit" i], [data-testid*="credit" i], header span, header div, header button, nav span, nav button, .cdk-overlay-pane span, .cdk-overlay-pane div'
    );
    for (const el of candidates) {
      const txt = (el.getAttribute('aria-label') || el.textContent || '').trim();
      if (!/credits?\b/i.test(txt) || /generating\s+will\s+use/i.test(txt) || txt.length > 120) {
        continue;
      }

      const ratioMatch = txt.replace(/,/g, '').match(/(\d{1,7})\s*(?:\/|of)\s*(\d{1,7})\s*(?:ai\s+|flow\s+)?credits?/i);
      if (ratioMatch) {
        return {
          remaining: Number.parseInt(ratioMatch[1], 10),
          monthlyAllowance: Number.parseInt(ratioMatch[2], 10),
        };
      }

      const singleMatch = txt
        .replace(/,/g, '')
        .match(/(\d{1,7})\s*(?:ai\s+|flow\s+)?credits?\s*(?:left|remaining|available)\b/i);
      if (singleMatch) {
        return {
          remaining: Number.parseInt(singleMatch[1], 10),
          monthlyAllowance: null,
        };
      }
    }

    return { remaining: null, monthlyAllowance: null };
  }

  function extractLiveModels() {
    const modelsLive = { ...lastDiscoveredModels };
    const optionNodes = document.querySelectorAll(
      '[data-flow-model], [role="option"], [role="menuitem"], [role="menuitemradio"], mat-option, [data-testid*="model-option" i]'
    );

    for (const node of optionNodes) {
      const rawText = (node.getAttribute('data-flow-model') || node.textContent || '')
        .replace(/\b(?:volume_up|arrow_drop_down|check)\b/g, ' ')
        .replace(/\s+/g, ' ')
        .trim();
      if (!rawText) continue;
      if (/deprecated/i.test(rawText) || node.getAttribute('aria-disabled') === 'true') {
        continue;
      }

      const costAttr = node.getAttribute('data-credit-cost');
      if (costAttr !== null) {
        const cleanName = rawText.slice(0, 64);
        const parsedCost = parseIntegerFromText(costAttr);
        if (cleanName && parsedCost !== null) {
          modelsLive[cleanName] = parsedCost;
        }
        continue;
      }

      const match = rawText.replace(/,/g, '').match(/^([A-Za-z0-9 .[\]()/_-]{3,56}?)\s*[·•|-]?\s*(\d{1,4})\s*credits?/i);
      if (match) {
        const name = match[1].trim();
        const cost = Number.parseInt(match[2], 10);
        if (name && Number.isFinite(cost)) {
          modelsLive[name] = cost;
        }
      }
    }

    return modelsLive;
  }

  let cachedRpcCredits = null;
  let cachedRpcCreditsAtMs = 0;
  const RPC_CREDITS_TTL_MS = 45_000;

  const TWO_POOL_FLOW_SKUS = new Set([1, 2, 3, 8, 9, 10]);

  function toOptionalNonNegativeInt(val) {
    if (val === null || val === undefined || val === '' || typeof val === 'boolean') {
      return null;
    }
    const n = Number(val);
    return Number.isFinite(n) ? Math.max(0, Math.floor(n)) : null;
  }

  function mapFlowSkuToPlanTier(sku, paygateTier, flowRemaining) {
    if (sku === 1) return 'PLUS';
    if (sku === 2 || sku === 5 || sku === 6) return 'PRO';
    if (sku === 3 || sku === 7 || sku === 9 || sku === 10) return 'ULTRA';
    if ((flowRemaining ?? 0) >= 10_000 || paygateTier === 2) return 'ULTRA';
    if ((flowRemaining ?? 0) >= 500 || paygateTier === 1 || paygateTier === 8) return 'PRO';
    return 'FREE';
  }

  function parseNzlxgCreditsPayload(rawText) {
    const raw = String(rawText || '');
    if (!raw.includes('nzlxg')) return null;
    const cleaned = raw.replace(/^\)\]\}'\s*/, '');
    let payloadStr = '';
    for (const line of cleaned.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed.startsWith('[')) continue;
      try {
        const outer = JSON.parse(trimmed);
        if (Array.isArray(outer)) {
          for (const item of outer) {
            if (
              Array.isArray(item) &&
              item[0] === 'wrb.fr' &&
              item[1] === 'nzlxg' &&
              typeof item[2] === 'string'
            ) {
              payloadStr = item[2];
              break;
            }
          }
        }
      } catch {
        // Ignore non-JSON envelope line lengths
      }
      if (payloadStr) break;
    }

    if (!payloadStr) return null;
    try {
      // GetCreditsResponse (`nzlxg`) JSPB wire layout:
      //   arr[0] (field 1): totalCombinedCredits (`subscriptionCredits + topUpCredits`)
      //   arr[1] (field 2): userPaygateTier
      //   arr[2] (field 3): sku (`1`=PLUS, `2|5|6`=PRO, `3|7|9|10`=ULTRA)
      //   arr[4] (field 5): topUpCredits (separate Google One AI Credits backup pool)
      //   arr[5] (field 6): subscriptionCredits (dedicated Google Flow Credits: monthly + 50 daily)
      const arr = JSON.parse(payloadStr);
      if (!Array.isArray(arr)) return null;

      const totalCombined = toOptionalNonNegativeInt(arr[0]);
      const paygateTier = toOptionalNonNegativeInt(arr[1]);
      const sku = toOptionalNonNegativeInt(arr[2]);
      const topUpAiCredits = toOptionalNonNegativeInt(arr[4]);
      const subscriptionFlowCredits = toOptionalNonNegativeInt(arr[5]);

      const isTwoPoolSku =
        (sku !== null && TWO_POOL_FLOW_SKUS.has(sku)) || subscriptionFlowCredits !== null;

      let remaining = null;
      let aiCredits = null;
      if (isTwoPoolSku) {
        if (subscriptionFlowCredits !== null) {
          remaining = subscriptionFlowCredits;
        } else if (totalCombined !== null) {
          remaining = Math.max(0, totalCombined - (topUpAiCredits ?? 0));
        }
        aiCredits =
          topUpAiCredits ??
          (totalCombined !== null && subscriptionFlowCredits !== null
            ? Math.max(0, totalCombined - subscriptionFlowCredits)
            : null);
      } else {
        remaining = totalCombined;
      }

      if (remaining === null) return null;
      const planTier = mapFlowSkuToPlanTier(sku, paygateTier, remaining);
      return { remaining, monthlyAllowance: null, aiCredits, planTier };
    } catch {
      return null;
    }
  }

  function extractEphemeralWizTokensFromDom() {
    const scripts = document.querySelectorAll('script');
    let at = '';
    let sid = '';
    let bl = '';
    for (const s of scripts) {
      const txt = s.textContent || '';
      if (!txt || (!txt.includes('SNlM0e') && !txt.includes('cfb2h'))) continue;
      if (!at) {
        const mAt = /"SNlM0e":"((?:[^"\\]|\\.)*)"/.exec(txt);
        if (mAt) at = mAt[1];
      }
      if (!sid) {
        const mSid = /"FdrFJe":"((?:[^"\\]|\\.)*)"/.exec(txt);
        if (mSid) sid = mSid[1];
      }
      if (!bl) {
        const mBl = /"cfb2h":"((?:[^"\\]|\\.)*)"/.exec(txt);
        if (mBl) bl = mBl[1];
      }
      if (at && bl) break;
    }
    return at ? { at, sid, bl } : null;
  }

  async function fetchLiveCreditsViaSameOriginRpc(forceRefresh = false) {
    if (
      !forceRefresh &&
      cachedRpcCredits &&
      Date.now() - cachedRpcCreditsAtMs < RPC_CREDITS_TTL_MS
    ) {
      return cachedRpcCredits;
    }
    if (globalThis.location?.origin !== 'https://flow.google.com') {
      return null;
    }
    const tokens = extractEphemeralWizTokensFromDom();
    if (!tokens) {
      return null;
    }
    try {
      const params = new URLSearchParams({
        rpcids: 'nzlxg',
        'source-path': globalThis.location.pathname || '/',
        rt: 'c',
      });
      if (tokens.sid) params.set('f.sid', tokens.sid);
      if (tokens.bl) params.set('bl', tokens.bl);

      const body = new URLSearchParams({
        'f.req': JSON.stringify([[['nzlxg', '[]', null, 'generic']]]),
        at: tokens.at,
      });

      const resp = await fetch(
        `/_/AiSandboxAngularFrontend/data/batchexecute?${params.toString()}`,
        {
          method: 'POST',
          credentials: 'same-origin',
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8',
            'X-Same-Domain': '1',
          },
          body: body.toString(),
        }
      );
      if (!resp.ok) return null;
      const rawText = await resp.text();
      const parsed = parseNzlxgCreditsPayload(rawText);
      if (parsed) {
        cachedRpcCredits = parsed;
        cachedRpcCreditsAtMs = Date.now();
      }
      return parsed;
    } catch {
      return null;
    }
  }

  async function scrapeFlowStatus(options = {}) {
    await nextAnimationFrame();

    if (detectChallengeInDom()) {
      return {
        tabState: 'captcha_paused',
        accountAlias: 'FLOW-USER',
        planTier: 'UNKNOWN',
        flowCredits: { remaining: null, monthlyAllowance: null },
        modelsLive: {},
        updatedAt: new Date().toISOString(),
      };
    }

    if (detectLoginRequiredInDom()) {
      return {
        tabState: 'login_required',
        accountAlias: 'FLOW-USER',
        planTier: 'UNKNOWN',
        flowCredits: { remaining: null, monthlyAllowance: null },
        modelsLive: {},
        updatedAt: new Date().toISOString(),
      };
    }

    const domAccount = extractAccountAndTier();
    const domCredits = extractFlowCredits();
    const modelsLive = extractLiveModels();

    let planTier = domAccount.planTier;
    let flowCredits = domCredits;

    const rpcCredits = await fetchLiveCreditsViaSameOriginRpc(Boolean(options.forceRefreshCredits));
    if (rpcCredits) {
      flowCredits = {
        remaining: rpcCredits.remaining,
        monthlyAllowance: rpcCredits.monthlyAllowance,
        ...(rpcCredits.aiCredits !== null && rpcCredits.aiCredits !== undefined
          ? { aiCredits: rpcCredits.aiCredits }
          : {}),
      };
      if (rpcCredits.planTier) {
        planTier = rpcCredits.planTier;
      }
    }

    return {
      tabState: 'connected',
      accountAlias: domAccount.accountAlias,
      planTier,
      flowCredits,
      modelsLive,
      updatedAt: new Date().toISOString(),
    };
  }

  /**
   * Ensures Flow Agent conversational mode is switched OFF (Manual Mode ON)
   * so the composer renders deterministic per-generation credit quotes.
   */
  async function ensureManualComposerMode() {
    await nextAnimationFrame();
    const toggles = document.querySelectorAll(
      '[role="switch"], input[type="checkbox"], button[aria-pressed]'
    );
    for (const toggle of toggles) {
      const label = (
        toggle.getAttribute('aria-label') ||
        toggle.closest('label')?.textContent ||
        toggle.textContent ||
        ''
      )
        .replace(/\s+/g, ' ')
        .trim()
        .toLowerCase();

      if (label.includes('flow agent') || /(?:^|\s)agent$/.test(label)) {
        const isChecked =
          toggle.getAttribute('aria-checked') === 'true' ||
          toggle.getAttribute('aria-pressed') === 'true' ||
          (toggle instanceof HTMLInputElement && toggle.checked);
        if (isChecked) {
          toggle.click();
          await nextAnimationFrame();
        }
        return true;
      }
    }
    return true;
  }

  function triggerRealClick(el) {
    if (!el) return;
    if (typeof el.getBoundingClientRect === 'function' && typeof MouseEvent === 'function') {
      const rect = el.getBoundingClientRect();
      const clientX = rect.left + rect.width / 2;
      const clientY = rect.top + rect.height / 2;
      const opts = { bubbles: true, cancelable: true, composed: true, clientX, clientY, button: 0 };
      if (typeof PointerEvent === 'function') {
        el.dispatchEvent(new PointerEvent('pointerdown', { ...opts, pointerId: 1, isPrimary: true }));
      }
      el.dispatchEvent(new MouseEvent('mousedown', opts));
      if (typeof PointerEvent === 'function') {
        el.dispatchEvent(new PointerEvent('pointerup', { ...opts, pointerId: 1, isPrimary: true }));
      }
      el.dispatchEvent(new MouseEvent('mouseup', opts));
    }
    el.click();
  }

  function deriveDeterministicAssetId(rawSrc, mediaType = 'video', fallbackIndex = 0) {
    let key = String(rawSrc || '').trim();
    if (key) {
      try {
        const u = new URL(key, globalThis.location.origin);
        key = `${u.hostname}${u.pathname}`;
      } catch {
        // Keep raw string if non-standard
      }
    } else {
      key = `${mediaType}-${fallbackIndex}`;
    }
    let hash = 0x811c9dc5;
    for (let i = 0; i < key.length; i += 1) {
      hash ^= key.charCodeAt(i);
      hash = Math.imul(hash, 0x01000193) >>> 0;
    }
    return `fbm_${mediaType}_${hash.toString(16).padStart(8, '0')}`;
  }

  function scanCreditQuoteFromRoot(root) {
    if (!root) return null;

    // 1. Dec-2026 Flow settings popover credit link / label ("10 credits" / "10 créditos" / ".credit-cost-label")
    const directQuoteLinks = root.querySelectorAll(
      '.credit-cost-label, a, [role="link"], [data-testid*="quote" i]'
    );
    for (const node of directQuoteLinks) {
      const txt = (node.textContent || node.getAttribute('aria-label') || '')
        .replace(/[.,]/g, '')
        .replace(/\s+/g, ' ')
        .trim();
      const exactCredits = txt.match(/^(\d{1,5})\s*(?:credits?|cr[eé]ditos?)$/i);
      if (exactCredits) {
        return {
          quotedCredits: Number.parseInt(exactCredits[1], 10),
          source: 'dom_credit_cost_link',
        };
      }
    }

    const candidates = root.querySelectorAll(
      '[data-testid*="quote" i], [aria-live], span, div, p, button, a'
    );
    for (const node of candidates) {
      const txt = (node.textContent || node.getAttribute('aria-label') || '').replace(/,/g, '').trim();
      if (!txt || txt.length > 160) continue;
      const willUseMatch =
        txt.match(/generating\s+will\s+use\s+(\d{1,5})\s+credits?/i) ||
        txt.match(/(?:generar|se)\s+usar[aá]n?\s+(\d{1,5})\s+cr[eé]ditos?/i);
      if (willUseMatch) {
        return {
          quotedCredits: Number.parseInt(willUseMatch[1], 10),
          source: 'dom_generating_will_use',
        };
      }
      const btnCostMatch = txt.match(/\b(?:generate|generar)\b[^0-9]{0,20}(\d{1,5})\s*(?:credits?|cr[eé]ditos?)/i);
      if (btnCostMatch) {
        return {
          quotedCredits: Number.parseInt(btnCostMatch[1], 10),
          source: 'dom_generate_button',
        };
      }
      if (/\bfree\b|\b0\s*(?:credits?|cr[eé]ditos?)\b/i.test(txt) && /generate|generating|will\s+use|generar/i.test(txt)) {
        return { quotedCredits: 0, source: 'dom_zero_credit_badge' };
      }
    }
    return null;
  }

  async function clearCdkBackdrops() {
    for (let i = 0; i < 4; i += 1) {
      const backdrops = Array.from(
        document.querySelectorAll('.cdk-overlay-backdrop.cdk-overlay-backdrop-showing, .cdk-overlay-backdrop')
      );
      if (backdrops.length === 0) return;
      clickAngularControl(backdrops[backdrops.length - 1]);
      await sleepMs(160);
    }
  }

  async function closeSettingsOverlayIfOpen(triggerBtn) {
    const getOpenPanes = () =>
      Array.from(document.querySelectorAll('.cdk-overlay-pane')).filter(
        (p) =>
          isElementVisibleInViewport(p, 20, 20) ||
          Boolean(p.querySelector('.credit-cost-label, [role="radio"], [role="menuitem"]'))
      );

    for (let step = 0; step < 3; step += 1) {
      if (getOpenPanes().length === 0) return;
      const activeEl = document.activeElement;
      if (
        activeEl &&
        typeof activeEl.blur === 'function' &&
        !activeEl.classList?.contains('ProseMirror') &&
        !activeEl.closest?.('flow-base-prompt-box, flow-prompt-box, flow-rich-text-editor')
      ) {
        activeEl.blur();
      }
      (activeEl || document.body).dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Escape', code: 'Escape', bubbles: true, cancelable: true })
      );
      await sleepMs(180);
      if (getOpenPanes().length === 0) return;

      await clearCdkBackdrops();
      if (getOpenPanes().length === 0) return;

      if (triggerBtn && step === 2) {
        clickAngularControl(triggerBtn);
        await sleepMs(180);
      }
    }
  }

  let lastOverlayActiveModel = '';

  function clickAngularControl(el) {
    if (!el) return;
    const btn =
      el.tagName?.toLowerCase() === 'button'
        ? el
        : el.querySelector?.('button') || el;
    if (typeof btn.click === 'function') {
      btn.click();
    } else {
      triggerRealClick(btn);
    }
  }

  function isAngularToggleActive(el) {
    if (!el) return false;
    if (
      el.getAttribute('aria-checked') === 'true' ||
      el.getAttribute('aria-selected') === 'true' ||
      el.getAttribute('aria-pressed') === 'true' ||
      el.classList?.contains('mat-button-toggle-checked') ||
      el.closest?.('.mat-button-toggle-checked')
    ) {
      return true;
    }
    return Boolean(
      el.querySelector?.('[aria-checked="true"], [aria-selected="true"], [aria-pressed="true"]')
    );
  }

  async function configureAngularSettingsOverlay(intent, isDirectAgentFirst = false) {
    const hasRealLayoutDimensions = () =>
      Array.from(document.querySelectorAll('button')).some(
        (b) => typeof b.getBoundingClientRect === 'function' && b.getBoundingClientRect().width > 8
      );
    const findSettingsTrigger = () => {
      const checkReal = hasRealLayoutDimensions();
      return (
        Array.from(
          document.querySelectorAll(
            '.settings-trigger-button, button[aria-label="Settings trigger" i], button[aria-label*="configuraci" i][aria-haspopup], button[aria-label*="ajustes" i][aria-haspopup]'
          )
        ).find((btn) => {
          if (btn.closest?.('flow-chat-feed, flow-chat-request-bubble, flow-agent-panel')) return false;
          if (!checkReal || typeof btn.getBoundingClientRect !== 'function') return true;
          const r = btn.getBoundingClientRect();
          return r.width >= 8 && r.height >= 8;
        }) || null
      );
    };

    const triggerBtn = findSettingsTrigger();
    if (!triggerBtn) {
      return false;
    }

    lastOverlayQuotedCredits = null;
    lastOverlayActiveModel = '';

    const findSettingsPane = () => {
      const panes = Array.from(document.querySelectorAll('.cdk-overlay-pane'));
      return (
        panes.find((p) =>
          p.querySelector(
            '.credit-cost-label, [role="radiogroup"], [role="radio"], [role="tablist"], [role="tab"], mat-button-toggle, button[aria-pressed]'
          )
        ) || null
      );
    };

    let pane = findSettingsPane();
    if (!pane) {
      await clearCdkBackdrops();
    }
    for (let attempt = 0; attempt < 3 && !pane; attempt += 1) {
      clickAngularControl(findSettingsTrigger() || triggerBtn);
      for (let i = 0; i < 12 && !pane; i += 1) {
        await sleepMs(100);
        pane = findSettingsPane();
      }
    }

    if (!pane) {
      return false;
    }

    const clickToggleMatching = async (predicate) => {
      const currentPane = findSettingsPane() || pane;
      const controls = Array.from(
        currentPane.querySelectorAll(
          '[role="radio"], [role="tab"], button[aria-pressed], mat-button-toggle'
        )
      );
      const match = controls.find(predicate);
      if (match && !isAngularToggleActive(match)) {
        clickAngularControl(match);
        await sleepMs(260);
      }
    };

    // 1. Classic layout only: Media type (Video/Vídeo vs Image/Imagen) & Ingredients/Frames
    if (!isDirectAgentFirst) {
      await clickToggleMatching((r) => {
        const iconTxt = (r.querySelector('mat-icon')?.textContent || '').trim().toLowerCase();
        const fullTxt = (r.textContent || r.getAttribute('aria-label') || '')
          .replace(/\s+/g, ' ')
          .trim()
          .toLowerCase();
        if (intent.mediaType === 'video') {
          return iconTxt === 'videocam' || iconTxt === 'movie' || /\bv[ií]deos?\b/.test(fullTxt);
        }
        return iconTxt === 'image' || /\b(?:images?|im[aá]genes?|imagen)\b/.test(fullTxt);
      });

      if (intent.mediaType === 'video') {
        const wantsFrames = Boolean(intent.startFrameAssetId);
        await clickToggleMatching((r) => {
          const fullTxt = (r.textContent || r.getAttribute('aria-label') || '').toLowerCase();
          return wantsFrames
            ? /\b(?:frames?|fotogramas?)\b/.test(fullTxt)
            : /\b(?:ingredients?|ingredientes?)\b/.test(fullTxt);
        });
      }
    }

    pane = findSettingsPane() || pane;

    // 2. Model dropdown BEFORE aspect ratio (disambiguating [Lower Priority])
    const findModelDropdownBtn = (rootPane) =>
      rootPane.querySelector(
        'button[aria-label="Select model family" i], button[aria-label*="model" i], button[aria-label*="modelo" i], [role="combobox"][aria-label*="model" i]'
      ) ||
      Array.from(rootPane.querySelectorAll('button, [role="combobox"]')).find((b) => {
        const lbl = (b.getAttribute('aria-label') || '').toLowerCase();
        if (lbl.startsWith('aspect ratio') || lbl.includes('aspecto')) return false;
        const icons = Array.from(b.querySelectorAll('mat-icon')).map((i) => (i.textContent || '').trim());
        return icons.includes('arrow_drop_down') || icons.includes('expand_more');
      });

    let modelDropdownBtn = findModelDropdownBtn(pane);

    const cleanModelLabel = (str) =>
      String(str || '')
        .replace(/\b(?:volume_up|arrow_drop_down|expand_more|check)\b/gi, ' ')
        .replace(/\s+/g, ' ')
        .trim();

    if (modelDropdownBtn && intent.model) {
      const desiredLower = cleanModelLabel(intent.model).toLowerCase();
      const wantsLowerPriority = /lower\s+priority|baja\s+prioridad/i.test(desiredLower);
      const matchesRequestedModel = (candidateText) => {
        const cleaned = cleanModelLabel(candidateText).toLowerCase();
        if (!cleaned || /deprecated|obsoleto/i.test(cleaned)) return false;
        if (!wantsLowerPriority && /lower\s+priority|baja\s+prioridad/i.test(cleaned)) {
          return false;
        }
        return cleaned === desiredLower || cleaned.includes(desiredLower);
      };

      if (!matchesRequestedModel(modelDropdownBtn.textContent)) {
        clickAngularControl(modelDropdownBtn);
        let menuItems = [];
        for (let t = 0; t < 12; t += 1) {
          await sleepMs(120);
          const allPanes = Array.from(document.querySelectorAll('.cdk-overlay-pane'));
          const menuPanes = allPanes.filter((p) => p !== pane);
          const searchRoots = menuPanes.length > 0 ? [...menuPanes.reverse()] : [pane];
          menuItems = searchRoots.flatMap((root) =>
            Array.from(
              root.querySelectorAll(
                '[role="menuitem"], [role="menuitemradio"], [role="option"], mat-option, button.mat-mdc-menu-item'
              )
            )
          );
          if (menuItems.length > 0) break;
        }

        const targetItem =
          menuItems.find(
            (el) =>
              el.getAttribute('aria-disabled') !== 'true' &&
              cleanModelLabel(el.textContent).toLowerCase() === desiredLower &&
              (wantsLowerPriority || !/lower\s+priority|baja\s+prioridad/i.test(el.textContent || ''))
          ) ||
          menuItems.find(
            (el) =>
              el.getAttribute('aria-disabled') !== 'true' &&
              matchesRequestedModel(el.textContent)
          );

        if (targetItem) {
          clickAngularControl(targetItem);
          await sleepMs(320);
        } else {
          (document.activeElement || document.body).dispatchEvent(
            new KeyboardEvent('keydown', { key: 'Escape', code: 'Escape', bubbles: true, cancelable: true })
          );
          await sleepMs(180);
          if (!findSettingsPane()) {
            clickAngularControl(findSettingsTrigger() || triggerBtn);
            for (let i = 0; i < 10 && !findSettingsPane(); i += 1) {
              await sleepMs(100);
            }
          }
        }
      }
    }

    pane = findSettingsPane() || pane;

    // 3. Aspect ratio (Dec-2026 "Aspect ratio: <ratio>" menu button OR radio "9:16" / "16:9")
    if (intent.aspectRatio) {
      const aspectMenuBtn = pane.querySelector(
        'button[aria-label^="Aspect ratio:" i], button[aria-label*="Relación de aspecto" i], button[aria-label*="Relacion de aspecto" i]'
      );
      if (aspectMenuBtn) {
        const curLabel = (aspectMenuBtn.getAttribute('aria-label') || aspectMenuBtn.textContent || '').trim();
        if (!curLabel.includes(intent.aspectRatio)) {
          clickAngularControl(aspectMenuBtn);
          let ratioItem = null;
          const ratioRe = new RegExp(`^\\s*${intent.aspectRatio.replace(':', '\\:')}(?:\\s|$)`);
          for (let t = 0; t < 10 && !ratioItem; t += 1) {
            await sleepMs(100);
            const items = Array.from(
              document.querySelectorAll('.cdk-overlay-pane [role="menuitemradio"], .cdk-overlay-pane [role="menuitem"]')
            );
            ratioItem =
              items.find((el) => ratioRe.test((el.textContent || el.getAttribute('aria-label') || '').trim())) ||
              items.find((el) => (el.textContent || '').includes(intent.aspectRatio)) ||
              null;
          }
          if (ratioItem) {
            clickAngularControl(ratioItem);
            await sleepMs(260);
          } else {
            (document.activeElement || document.body).dispatchEvent(
              new KeyboardEvent('keydown', { key: 'Escape', code: 'Escape', bubbles: true, cancelable: true })
            );
            await sleepMs(160);
          }
        }
      } else {
        const expectedIcon = `crop_${intent.aspectRatio.replace(':', '_')}`;
        await clickToggleMatching((r) => {
          const iconTxt = (r.querySelector('mat-icon')?.textContent || '').trim().toLowerCase();
          const fullTxt = (r.textContent || r.getAttribute('aria-label') || '')
            .replace(/\s+/g, ' ')
            .trim();
          if (iconTxt === expectedIcon || fullTxt.includes(intent.aspectRatio)) {
            return true;
          }
          if (intent.aspectRatio === '9:16') {
            return iconTxt === 'crop_portrait' || /\b(?:portrait|vertical)\b/i.test(fullTxt);
          }
          if (intent.aspectRatio === '16:9') {
            return iconTxt === 'crop_landscape' || /\b(?:landscape|horizontal)\b/i.test(fullTxt);
          }
          return false;
        });
      }
    }

    // 4. Default output count to x1 so a single generation never silently bills x2/x4
    pane = findSettingsPane() || pane;
    await clickToggleMatching((r) => /^\s*x1\s*$/i.test((r.textContent || r.getAttribute('aria-label') || '').trim()));

    // 5. Capture live "<N> credits" quote while settings pane is visible
    await sleepMs(220);
    pane = findSettingsPane() || pane;
    modelDropdownBtn = findModelDropdownBtn(pane) || modelDropdownBtn;
    const triggerText = cleanModelLabel((findSettingsTrigger() || triggerBtn)?.textContent || '');
    const activeModelName = modelDropdownBtn
      ? cleanModelLabel(modelDropdownBtn.textContent)
      : triggerText || intent.model || '';
    lastOverlayActiveModel = activeModelName;

    const liveOverlayQuote = scanCreditQuoteFromRoot(pane);
    if (liveOverlayQuote) {
      lastOverlayQuotedCredits = {
        quotedCredits: liveOverlayQuote.quotedCredits,
        source: 'cdk_settings_overlay',
      };
      if (activeModelName) {
        lastDiscoveredModels[activeModelName] = liveOverlayQuote.quotedCredits;
      }
    } else if (intent.mediaType === 'image') {
      lastOverlayQuotedCredits = { quotedCredits: 0, source: 'cdk_image_zero_credit' };
    }

    await closeSettingsOverlayIfOpen(findSettingsTrigger() || triggerBtn);
    return true;
  }

  function findComposerInput() {
    const excludedChromeSelector =
      'flow-chat-feed, flow-chat-request-bubble, flow-chat-media-gallery, flow-editable-text, flow-agent-centric-nav-rail, flow-agent-session-nav-list, flow-banner, flow-retention-optin-banner, header, nav';
    const editableSelectors = [
      '.ProseMirror[contenteditable="true"]',
      'flow-structured-prompt-text [contenteditable="true"]',
      '[contenteditable="true"][role="textbox"]',
      'main [contenteditable="true"]',
      '[contenteditable="true"]',
    ];
    // Prefer main bottom project composer outside docked flow-agent-panel, nav-rail, and historical chat bubbles
    for (const excludeAgentPanel of [true, false]) {
      for (const sel of editableSelectors) {
        const matches = Array.from(document.querySelectorAll(sel)).filter((node) => {
          if (node.closest?.(excludedChromeSelector)) return false;
          if (excludeAgentPanel && node.closest?.('flow-agent-panel')) return false;
          return isElementVisibleInViewport(node, 24, 12);
        });
        if (matches.length > 0) {
          matches.sort((a, b) => {
            const ra = typeof a.getBoundingClientRect === 'function' ? a.getBoundingClientRect().top : 0;
            const rb = typeof b.getBoundingClientRect === 'function' ? b.getBoundingClientRect().top : 0;
            return rb - ra;
          });
          return matches[0];
        }
      }
    }

    const textareaSelectors = [
      'textarea[data-flow-prompt]',
      'textarea[placeholder*="create" i]',
      'textarea[placeholder*="prompt" i]',
      'textarea[placeholder*="describe" i]',
      'textarea',
    ];
    for (const sel of textareaSelectors) {
      const nodes = document.querySelectorAll(sel);
      for (const node of nodes) {
        if (node.closest?.(excludedChromeSelector) || node.closest?.('flow-agent-panel')) continue;
        if (isElementVisibleInViewport(node, 24, 12)) {
          return node;
        }
      }
    }

    return Array.from(
      document.querySelectorAll(
        '.ProseMirror[contenteditable="true"], flow-structured-prompt-text [contenteditable="true"], textarea[data-flow-prompt], [contenteditable="true"][role="textbox"], main [contenteditable="true"], textarea'
      )
    ).find((el) => !el.closest?.(excludedChromeSelector)) || null;
  }

  async function ensureFlowProjectCanvasOpen() {
    const onProjectRoute = /\/project\//i.test(globalThis.location?.pathname || '');
    if (onProjectRoute && findComposerInput()) {
      return true;
    }
    if (!onProjectRoute) {
      const candidates = Array.from(document.querySelectorAll('a[href*="/project/"], button'));
      const existingProjectLink = candidates.find((el) => el.matches?.('a[href*="/project/"]'));
      const newProjectBtn = candidates.find((el) =>
        /\b(?:new\s+project|nuevo\s+proyecto|create\s+project|crear\s+proyecto)\b/i.test(
          (el.textContent || el.getAttribute('aria-label') || '').replace(/\s+/g, ' ').trim()
        )
      );
      const target = existingProjectLink || newProjectBtn;
      if (target) {
        clickAngularControl(target);
        for (let i = 0; i < 25; i += 1) {
          await sleepMs(200);
          if (findComposerInput()) {
            return true;
          }
        }
      }
    }
    return Boolean(findComposerInput());
  }

  function callProseMirrorBridge(op, text = '') {
    if (typeof chrome === 'undefined' || !chrome.runtime?.sendMessage) {
      return Promise.resolve({ ok: false, reason: 'no_runtime' });
    }
    return new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage({ type: 'FLOW_PROSEMIRROR_OP', op, text }, (resp) => {
          if (chrome.runtime.lastError) {
            resolve({ ok: false, reason: chrome.runtime.lastError.message });
            return;
          }
          resolve(resp || { ok: false, reason: 'no_response' });
        });
      } catch {
        resolve({ ok: false, reason: 'send_exception' });
      }
    });
  }

  async function closeDockedAgentPanelIfOpen() {
    // Dismiss any "OK, got it" / "Entendido" floating onboarding popover that intercepts clicks
    const gotItBtn = Array.from(document.querySelectorAll('button')).find((b) => {
      const aria = (b.getAttribute('aria-label') || '').replace(/\s+/g, ' ').trim();
      const txt = (b.textContent || '').replace(/\s+/g, ' ').trim();
      return /\b(?:ok,?\s*got\s*it|entendido)\b/i.test(aria) || /\b(?:ok,?\s*got\s*it|entendido)\b/i.test(txt);
    });
    if (gotItBtn) {
      clickAngularControl(gotItBtn);
      await sleepMs(180);
    }

    const closeSelectors = [
      'flow-agent-panel .agent-panel-header button[aria-label*="Close" i]',
      'flow-agent-panel .agent-panel-header button[aria-label*="Cerrar" i]',
      'flow-agent-panel button[aria-label*="Close" i]',
      'button[aria-label*="Close agent" i]',
      'button[aria-label*="Collapse agent" i]',
    ].join(', ');
    let closeBtn = document.querySelector(closeSelectors);
    if (!closeBtn) {
      const headerBtns = Array.from(
        document.querySelectorAll('flow-agent-panel .agent-panel-header button, flow-agent-panel header button')
      );
      closeBtn =
        headerBtns.find((b) => {
          const ic = (b.querySelector('mat-icon')?.textContent || '').trim().toLowerCase();
          return ic === 'close' || ic === 'right_panel_close' || ic === 'dock_to_right';
        }) || null;
    }
    if (closeBtn) {
      clickAngularControl(closeBtn);
      await sleepMs(400);
    }
    await clearCdkBackdrops();
  }

  function findActiveDirectCommandChip() {
    const excluded =
      'flow-chat-feed, flow-chat-request-bubble, flow-chat-media-gallery, flow-agent-centric-nav-rail, flow-agent-panel, header, nav';
    const compRoot = findComposerContainer();
    if (compRoot && typeof compRoot.querySelector === 'function') {
      const inComp = compRoot.querySelector('.direct-command-chip');
      if (inComp) return inComp;
    }
    return (
      Array.from(document.querySelectorAll('.direct-command-chip')).find(
        (el) => !el.closest?.(excluded)
      ) || null
    );
  }

  function findRemoveCommandButton() {
    const excluded =
      'flow-chat-feed, flow-chat-request-bubble, flow-chat-media-gallery, flow-agent-centric-nav-rail, flow-agent-panel, header, nav';
    const selector =
      'button[aria-label="Remove command" i], button[aria-label*="Quitar comando" i], button[aria-label*="Eliminar comando" i], .direct-command-chip button';
    const compRoot = findComposerContainer();
    if (compRoot && typeof compRoot.querySelector === 'function') {
      const inComp = compRoot.querySelector(selector);
      if (inComp) return inComp;
    }
    return (
      Array.from(document.querySelectorAll(selector)).find((el) => !el.closest?.(excluded)) || null
    );
  }

  function readChipLabelWithoutIcons(chip) {
    if (!chip) return '';
    const clone = typeof chip.cloneNode === 'function' ? chip.cloneNode(true) : null;
    if (clone && typeof clone.querySelectorAll === 'function') {
      clone.querySelectorAll('mat-icon, button').forEach((n) => n.remove());
      const cleaned = (clone.textContent || '').replace(/\s+/g, ' ').trim().toLowerCase();
      if (cleaned) return cleaned;
    }
    return (chip.textContent || '').replace(/\s+/g, ' ').trim().toLowerCase();
  }

  function hasActiveDirectCommandChip(expectedCommand = '') {
    const chip = findActiveDirectCommandChip();
    const removeBtn = findRemoveCommandButton();
    if (!chip && !removeBtn) return false;
    if (!expectedCommand) return true;
    const chipTxt = readChipLabelWithoutIcons(chip || removeBtn?.parentElement);
    if (!chipTxt) {
      // Remove command button is mounted without readable text label
      return Boolean(removeBtn);
    }
    if (expectedCommand === 'video') {
      return /\/?v[ií]deo/i.test(chipTxt);
    }
    if (expectedCommand === 'image') {
      return /\/?(?:image|imagen)/i.test(chipTxt);
    }
    if (expectedCommand === 'animate') {
      return /\/?(?:animate|animar)/i.test(chipTxt);
    }
    return true;
  }

  function isAgentFirstComposer() {
    const hasLegacyAgentSwitch = Array.from(
      document.querySelectorAll('[role="switch"], button[aria-pressed]')
    ).some((el) => {
      const lbl = (el.getAttribute('aria-label') || el.textContent || '').replace(/\s+/g, ' ').trim();
      return /^(?:Flow\s+)?Agent$/i.test(lbl);
    });
    if (hasLegacyAgentSwitch) return false;
    if (
      document.querySelector('.direct-command-chip') ||
      findRemoveCommandButton() ||
      document.querySelector('flow-agent-panel')
    ) {
      return true;
    }
    const input = findComposerInput();
    if (input?.classList?.contains('ProseMirror')) {
      return true;
    }
    const placeholderNode =
      input?.querySelector?.('[data-placeholder]') ||
      document.querySelector('.ProseMirror [data-placeholder], [data-placeholder*="direct" i], [data-placeholder*="/" i]');
    const hint = (
      input?.getAttribute?.('aria-label') ||
      input?.getAttribute?.('placeholder') ||
      input?.getAttribute?.('data-placeholder') ||
      placeholderNode?.getAttribute?.('data-placeholder') ||
      ''
    ).toLowerCase();
    return hint.includes('direct prompting') || hint.includes('/ for ') || hint.includes('/ para ');
  }

  function setEditableText(input, text) {
    if (!input) return;
    if (input instanceof HTMLTextAreaElement || input instanceof HTMLInputElement) {
      input.focus();
      const proto =
        input instanceof HTMLTextAreaElement
          ? HTMLTextAreaElement.prototype
          : HTMLInputElement.prototype;
      const nativeSetter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
      if (nativeSetter) {
        nativeSetter.call(input, text);
      } else {
        input.value = text;
      }
      input.dispatchEvent(
        new InputEvent('input', {
          bubbles: true,
          inputType: text ? 'insertText' : 'deleteContentBackward',
          data: text || null,
        })
      );
      input.dispatchEvent(new Event('change', { bubbles: true }));
      return;
    }

    input.focus();
    if (!input.classList?.contains('ProseMirror-focused')) {
      input.dispatchEvent(new FocusEvent('focus', { bubbles: false, composed: true }));
      input.dispatchEvent(new FocusEvent('focusin', { bubbles: true, composed: true }));
    }
    const targetP = input.querySelector?.('p') || input;
    let applied = false;
    try {
      const selection = globalThis.getSelection?.();
      if (selection) {
        const range = document.createRange();
        range.selectNodeContents(targetP);
        selection.removeAllRanges();
        selection.addRange(range);
      }
      if (typeof document.execCommand === 'function') {
        applied = text
          ? document.execCommand('insertText', false, text)
          : document.execCommand('delete', false);
      }
    } catch {
      applied = false;
    }

    const currentTxt = (input.textContent || '').trim();
    const expectedCheck = text ? currentTxt.includes(text.slice(0, 18).trim()) : currentTxt === '';
    if (!applied || !expectedCheck) {
      // Dispatch beforeinput BEFORE mutating ProseMirror's existing <p> node so unfocused tabs keep selection state
      targetP.dispatchEvent(
        new InputEvent('beforeinput', {
          bubbles: true,
          cancelable: true,
          composed: true,
          inputType: text ? 'insertText' : 'deleteContentBackward',
          data: text || null,
        })
      );
      if (input.classList?.contains('ProseMirror') && input.querySelector?.('p')) {
        const p = input.querySelector('p');
        if (text) {
          const tn = document.createTextNode(text);
          p.replaceChildren(tn);
          try {
            const sel = globalThis.getSelection?.();
            if (sel) {
              const r = document.createRange();
              r.setStart(tn, tn.nodeValue.length);
              r.collapse(true);
              sel.removeAllRanges();
              sel.addRange(r);
            }
          } catch {
            // ignore selection error
          }
        } else {
          p.replaceChildren(document.createElement('br'));
        }
      } else {
        input.textContent = text;
      }
      targetP.dispatchEvent(
        new InputEvent('input', {
          bubbles: true,
          composed: true,
          inputType: text ? 'insertText' : 'deleteContentBackward',
          data: text || null,
        })
      );
    }
  }

  async function ensureAgentFirstDirectCommand(intent) {
    const command =
      intent.mediaType === 'image'
        ? 'image'
        : intent.startFrameAssetId
          ? 'animate'
          : 'video';

    if (hasActiveDirectCommandChip(command)) {
      return true;
    }

    const removeBtn = findRemoveCommandButton();
    if (removeBtn) {
      clickAngularControl(removeBtn);
      await sleepMs(300);
    }

    const clearBtn = document.querySelector(
      'button[aria-label="Clear prompt" i], button[aria-label*="Borrar" i]'
    );
    if (clearBtn && !clearBtn.disabled) {
      clickAngularControl(clearBtn);
      await sleepMs(160);
    }

    const cmdRegex =
      command === 'video'
        ? /(?:^|\s)\/?v[ií]deo\b/i
        : command === 'animate'
          ? /(?:^|\s)\/?(?:animate|animar)\b/i
          : /(?:^|\s)\/?(?:image|imagen)\b/i;

    // 1. Check if Flow renders a clickable quick-command chip/button (works with zero window focus!)
    const quickChip = Array.from(
      document.querySelectorAll('button, [role="button"], mat-chip, mat-chip-option')
    ).find((el) => {
      if (el.closest('flow-grid-tile-container, flow-image-tile, flow-collection-tile, .direct-command-chip')) {
        return false;
      }
      const txt = (el.textContent || el.getAttribute('aria-label') || '').replace(/\s+/g, ' ').trim();
      return (
        new RegExp(`(?:^|\\s)/${command}\\b`, 'i').test(txt) ||
        (command === 'video' &&
          /^(?:videocam\s+)?(?:create\s+(?:a\s+)?video|crear\s+(?:un\s+)?v[ií]deo|\/video)$/i.test(txt)) ||
        (command === 'image' &&
          /^(?:image\s+)?(?:create\s+(?:an?\s+)?image|crear\s+(?:una\s+)?imagen|\/image)$/i.test(txt)) ||
        (command === 'animate' &&
          /^(?:animation\s+|movie_filter\s+)?(?:animate(?:\s+image)?|animar(?:\s+imagen)?|\/animate)$/i.test(txt))
      );
    });
    if (quickChip) {
      clickAngularControl(quickChip);
      for (let t = 0; t < 10; t += 1) {
        await sleepMs(120);
        if (hasActiveDirectCommandChip(command)) return true;
      }
    }

    // 2. Check if Flow has a "/" or "+" command menu button inside the composer bar
    const slashMenuTrigger = Array.from(
      document.querySelectorAll(
        'button[aria-label*="command" i], button[aria-label*="comando" i], button[aria-label*="slash" i], button[aria-label*="tools" i], button[aria-label*="herramientas" i]'
      )
    ).find((b) => !b.closest('.direct-command-chip') && isElementVisibleInViewport(b, 12, 12));
    if (slashMenuTrigger) {
      clickAngularControl(slashMenuTrigger);
      await sleepMs(220);
    }

    const findSlashMenuOption = () => {
      const options = Array.from(
        document.querySelectorAll(
          '[role="listbox"] [role="option"], .cdk-overlay-pane [role="option"], [role="menu"] [role="menuitem"], .cdk-overlay-pane [role="menuitemradio"], .cdk-overlay-pane button, .cdk-overlay-pane mat-list-item, [class*="command" i] [role="option"], [class*="command" i] button, [class*="command" i] [role="button"], [class*="slash" i] [role="option"], [class*="slash" i] button, [class*="suggestion" i] [role="option"], [class*="suggestion" i] button, [class*="suggestion" i] li'
        )
      ).filter((el) => !el.closest('.direct-command-chip, flow-grid-tile-container'));
      return (
        options.find((opt) => {
          const txt = (opt.textContent || opt.getAttribute('aria-label') || '').replace(/\s+/g, ' ').trim();
          return (
            new RegExp(`(?:^|\\s)/${command}\\b`, 'i').test(txt) ||
            (txt.includes('/') && cmdRegex.test(txt))
          );
        }) ||
        options.find((opt) => {
          if (!opt.closest('.cdk-overlay-pane, [role="listbox"], [role="menu"]')) return false;
          const txt = (opt.textContent || opt.getAttribute('aria-label') || '').replace(/\s+/g, ' ').trim();
          return cmdRegex.test(txt) && !/deprecated|lower\s+priority/i.test(txt);
        }) ||
        null
      );
    };

    for (let attempt = 0; attempt < 3; attempt += 1) {
      if (attempt > 0 && !hasActiveDirectCommandChip(command)) {
        const wrongRemoveBtn = findRemoveCommandButton();
        if (wrongRemoveBtn) {
          clickAngularControl(wrongRemoveBtn);
          await sleepMs(220);
        }
      }

      let cmdOption = findSlashMenuOption();
      if (!cmdOption) {
        const input = findComposerInput();
        if (!input) return false;

        // Always filter directly to `/<command>` so non-first commands (/image, /animate) become item #1!
        const typed = `/${command}`;
        const pmSlash = await callProseMirrorBridge('trigger_slash', typed);

        if (!pmSlash?.ok) {
          triggerRealClick(input);
          input.focus();
          setEditableText(input, '');
          await sleepMs(110);
          const targetEl = input.querySelector?.('p') || input;
          targetEl.dispatchEvent(
            new KeyboardEvent('keydown', { key: '/', code: 'Slash', keyCode: 191, which: 191, bubbles: true, cancelable: true })
          );
          setEditableText(input, '/');
          targetEl.dispatchEvent(
            new KeyboardEvent('keyup', { key: '/', code: 'Slash', keyCode: 191, which: 191, bubbles: true, cancelable: true })
          );
          await sleepMs(110);
          setEditableText(input, typed);
        }

        for (let t = 0; t < 12 && !cmdOption; t += 1) {
          await sleepMs(120);
          if (hasActiveDirectCommandChip(command)) return true;
          cmdOption = findSlashMenuOption();
        }
      }

      if (cmdOption) {
        clickAngularControl(cmdOption);
      } else {
        const pmConfirm = await callProseMirrorBridge('confirm_slash', command);
        if (!pmConfirm?.ok) {
          const input = findComposerInput();
          const targetEl = input?.querySelector?.('p') || input || document.body;
          const keyName = attempt === 1 ? 'Tab' : 'Enter';
          targetEl.dispatchEvent(
            new KeyboardEvent('keydown', { key: keyName, code: keyName, bubbles: true, cancelable: true })
          );
          targetEl.dispatchEvent(
            new KeyboardEvent('keyup', { key: keyName, code: keyName, bubbles: true, cancelable: true })
          );
        }
      }

      for (let t = 0; t < 12; t += 1) {
        await sleepMs(120);
        if (hasActiveDirectCommandChip(command)) {
          await sleepMs(180);
          return true;
        }
      }
    }

    return hasActiveDirectCommandChip(command);
  }

  function findComposerContainer() {
    const explicit = Array.from(
      document.querySelectorAll(
        '[data-flow-composer], flow-base-prompt-box, flow-prompt-box, flow-composer'
      )
    ).find(
      (el) =>
        !el.closest?.(
          'flow-chat-feed, flow-chat-request-bubble, flow-chat-media-gallery, flow-agent-panel'
        )
    );
    if (explicit) {
      return explicit;
    }

    const input = findComposerInput();
    if (!input) {
      return null;
    }

    let current = input.parentElement || input;
    let best = current;
    let depth = 0;
    const maxHeightPx =
      typeof globalThis.innerHeight === 'number' && globalThis.innerHeight > 400
        ? Math.min(420, Math.floor(globalThis.innerHeight * 0.5))
        : 420;

    while (
      current &&
      current !== document.body &&
      current !== document.documentElement &&
      depth < 8
    ) {
      const tag = current.tagName?.toLowerCase() || '';
      if (
        tag === 'main' ||
        tag === 'app-root' ||
        tag === 'cdk-virtual-scroll-viewport' ||
        tag === 'flow-agent-chat-page' ||
        tag.includes('project-page') ||
        tag.includes('project-view') ||
        current.classList?.contains('page-container') ||
        current.querySelector?.(
          'flow-chat-feed, flow-chat-request-bubble, flow-chat-media-gallery, flow-agent-centric-nav-rail, .page-container, cdk-virtual-scroll-viewport, [cdkscrollable], flow-grid-tile-container, flow-video-tile, flow-image-tile, flow-collection-tile, [data-testid*="asset-card" i], article[data-id], main figure'
        )
      ) {
        break;
      }
      if (typeof current.getBoundingClientRect === 'function') {
        const rect = current.getBoundingClientRect();
        if (rect && rect.height > maxHeightPx) {
          break;
        }
      }
      best = current;
      current = current.parentElement;
      depth += 1;
    }
    return best;
  }

  function isRemovableAttachmentButtonLabel(rawLabel) {
    const label = String(rawLabel || '')
      .replace(/\s+/g, ' ')
      .trim()
      .toLowerCase();
    if (!label) return false;
    if (
      label.includes('remove command') ||
      label.includes('quitar comando') ||
      label.includes('eliminar comando') ||
      label.includes('clear prompt') ||
      label.includes('borrar petici')
    ) {
      return false;
    }
    return /\b(?:remove|clear|delete|detach|quitar|eliminar|borrar)\s+(?:start\s+frame|first\s+frame|opening\s+frame|frame|ingredient|reference|image|media|attachment|asset|fotograma|ingrediente|referencia|imagen|adjunto)\b/i.test(
      label
    );
  }

  function readComposerAttachmentSnapshot(composerRoot) {
    const tokens = new Set();
    if (!composerRoot || typeof composerRoot.querySelectorAll !== 'function') {
      return {
        count: 0,
        tokens,
        matchesAsset: () => false,
      };
    }

    const candidates = [];
    const registerCandidate = (node) => {
      if (!node || !(node instanceof Element)) return;
      if (node.closest?.('.direct-command-chip, flow-grid-tile-container')) return;
      if (!candidates.includes(node)) {
        candidates.push(node);
      }
    };

    const attrNodes = composerRoot.querySelectorAll(
      '[data-flow-attached-asset], [data-attached-asset-id], [data-start-frame-id], [data-reference-asset-id], [data-asset-id], [data-flow-asset-id], [data-media-id], [data-flowbeam-asset-id]'
    );
    for (const node of attrNodes) {
      if (node.closest?.('.direct-command-chip, flow-grid-tile-container')) continue;
      const vals = [
        node.getAttribute('data-flow-attached-asset'),
        node.getAttribute('data-attached-asset-id'),
        node.getAttribute('data-start-frame-id'),
        node.getAttribute('data-reference-asset-id'),
        node.getAttribute('data-asset-id'),
        node.getAttribute('data-flow-asset-id'),
        node.getAttribute('data-media-id'),
        node.getAttribute('data-flowbeam-asset-id'),
      ].filter(Boolean);
      for (const val of vals) {
        const cleaned = String(val).trim();
        if (cleaned) {
          tokens.add(cleaned);
          tokens.add(cleaned.replace(/[^A-Za-z0-9_-]/g, ''));
        }
      }
      registerCandidate(node);
    }

    const chipNodes = composerRoot.querySelectorAll(
      '.attachment-chip, .ingredient-chip, .reference-chip, .frame-chip, .media-chip, .prompt-attachment, .start-frame-preview, .frame-slot-filled, [data-testid*="attachment" i], [data-testid*="ingredient-chip" i], [data-testid*="frame-preview" i], [data-testid*="reference-chip" i]'
    );
    for (const chip of chipNodes) {
      registerCandidate(chip);
    }

    const imgs = composerRoot.querySelectorAll('img');
    for (const img of imgs) {
      if (img.closest?.('.direct-command-chip, flow-grid-tile-container')) continue;
      const rawSrc = (img.currentSrc || img.src || img.getAttribute('src') || '').trim();
      if (!rawSrc || rawSrc === 'data:,') continue;
      const norm = normalizeMediaSeedUrl(rawSrc);
      if (norm) tokens.add(norm);
      const uuid = rawSrc.match(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i)?.[0];
      if (uuid) tokens.add(uuid.toLowerCase());
      registerCandidate(img);
    }

    const styledSlots = composerRoot.querySelectorAll('[style*="background-image" i]');
    for (const slot of styledSlots) {
      if (slot.closest?.('.direct-command-chip, flow-grid-tile-container')) continue;
      const styleVal = slot.getAttribute('style') || '';
      const urlMatch = /url\(["']?([^"')]+)["']?\)/i.exec(styleVal);
      if (urlMatch?.[1]) {
        const norm = normalizeMediaSeedUrl(urlMatch[1]);
        if (norm) tokens.add(norm);
        const uuid = urlMatch[1].match(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i)?.[0];
        if (uuid) tokens.add(uuid.toLowerCase());
        registerCandidate(slot);
      }
    }

    const buttons = composerRoot.querySelectorAll('button, [data-flow-remove-attachment]');
    for (const btn of buttons) {
      if (btn.closest?.('.direct-command-chip, flow-grid-tile-container')) continue;
      const lbl = btn.getAttribute('aria-label') || btn.getAttribute('title') || btn.textContent || '';
      if (btn.hasAttribute('data-flow-remove-attachment') || isRemovableAttachmentButtonLabel(lbl)) {
        registerCandidate(btn);
      }
    }

    const topLevelAttachments = candidates.filter(
      (el) => !candidates.some((other) => other !== el && typeof other.contains === 'function' && other.contains(el))
    );

    return {
      count: topLevelAttachments.length,
      tokens,
      matchesAsset(meta) {
        if (!meta) return false;
        const keys = [
          meta.assetId,
          meta.mediaId,
          meta.uuidFromSrc ? meta.uuidFromSrc.toLowerCase() : '',
          meta.canonicalSrc,
        ].filter(Boolean);
        return keys.some((k) => tokens.has(k));
      },
    };
  }

  async function clearComposerMediaAttachments() {
    const composerRoot = findComposerContainer();
    if (!composerRoot) return;

    for (let round = 0; round < 5; round += 1) {
      const root = findComposerContainer();
      if (!root) return;
      const buttons = Array.from(
        root.querySelectorAll(
          'button, [data-flow-remove-attachment], .attachment-chip [role="button"], .ingredient-chip [role="button"], .reference-chip [role="button"], .frame-chip [role="button"]'
        )
      ).filter((btn) => {
        if (btn.closest?.('.direct-command-chip, flow-grid-tile-container')) return false;
        if (btn.hasAttribute('data-flow-remove-attachment')) return true;
        const lbl = btn.getAttribute('aria-label') || btn.getAttribute('title') || btn.textContent || '';
        if (isRemovableAttachmentButtonLabel(lbl)) return true;
        if (
          btn.closest?.(
            '.attachment-chip, .ingredient-chip, .reference-chip, .frame-chip, .prompt-attachment, .start-frame-preview'
          )
        ) {
          const iconTxt = (btn.querySelector?.('mat-icon')?.textContent || btn.textContent || '')
            .trim()
            .toLowerCase();
          return iconTxt === 'close' || iconTxt === 'cancel' || iconTxt === 'clear' || iconTxt === '×' || iconTxt === 'x';
        }
        return false;
      });
      if (buttons.length === 0) return;
      clickAngularControl(buttons[0]);
      await sleepMs(120);
      await nextAnimationFrame();
    }
  }

  async function locateProjectCardOnGrid(assetId) {
    await scrapeVisibleAssetCardsOnce(100);
    await nextAnimationFrame();
    let card = findMountedCardByAssetId(assetId);
    if (card) {
      return card;
    }

    const scrollers = getFlowGridScrollContainers();
    for (const sc of scrollers) {
      const globalAssigned = new Set();
      const maxScroll = Math.max(0, sc.scrollHeight - (sc.clientHeight || 600));
      const step = Math.max(320, Math.floor((sc.clientHeight || 600) * 0.65));
      const positions = [];
      for (let pos = 0; pos < maxScroll; pos += step) {
        positions.push(pos);
      }
      positions.push(maxScroll);

      for (const pos of positions) {
        sc.scrollTop = pos;
        sc.dispatchEvent(new Event('scroll', { bubbles: true }));
        await sleepMs(100);
        await nextAnimationFrame();
        await scrapeVisibleAssetCardsOnce(100, globalAssigned);
        card = findMountedCardByAssetId(assetId);
        if (card) {
          return card;
        }
      }
    }

    return null;
  }

  function extractMountedCardMeta(card, assetId) {
    const isDirectImg = card.tagName?.toLowerCase() === 'img';
    const imgEl = isDirectImg ? card : card.querySelector?.('img');
    const imgSrc = imgEl?.currentSrc || imgEl?.src || imgEl?.getAttribute?.('src') || '';
    const videoSrc = readDirectVideoUrl(card);
    const src = imgSrc || videoSrc;
    const canonicalSrc = normalizeMediaSeedUrl(src);
    const uuidFromSrc =
      src.match(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i)?.[0] || '';
    const mediaId = (
      card.getAttribute('data-media-id') ||
      card.querySelector?.('[data-media-id]')?.getAttribute('data-media-id') ||
      card.getAttribute('data-asset-id') ||
      card.getAttribute('data-flow-asset-id') ||
      ''
    ).trim();
    const title = (
      card.getAttribute('data-prompt') ||
      card.getAttribute('aria-label') ||
      card.querySelector?.('figcaption, [data-testid*="prompt" i]')?.textContent ||
      imgEl?.alt ||
      ''
    )
      .replace(/\s+/g, ' ')
      .trim();

    return {
      assetId,
      mediaId,
      src,
      imgSrc,
      canonicalSrc,
      uuidFromSrc,
      title,
    };
  }

  async function revealTileHoverControls(card) {
    if (!card) return;
    if (typeof card.scrollIntoView === 'function') {
      try {
        card.scrollIntoView({ block: 'center', inline: 'nearest' });
      } catch {
        card.scrollIntoView();
      }
    }
    const innerTarget =
      card.querySelector?.('flow-image-tile, flow-video-tile, figure, img, video') || card;
    const rect =
      typeof innerTarget.getBoundingClientRect === 'function'
        ? innerTarget.getBoundingClientRect()
        : { left: 160, top: 160, width: 200, height: 200 };
    const evOpts = {
      bubbles: true,
      cancelable: true,
      composed: true,
      clientX: rect.left + (rect.width || 120) / 2,
      clientY: rect.top + (rect.height || 120) / 2,
    };
    for (const target of [card, innerTarget]) {
      if (typeof PointerEvent === 'function') {
        target.dispatchEvent(new PointerEvent('pointerenter', { ...evOpts, pointerId: 1, isPrimary: true }));
        target.dispatchEvent(new PointerEvent('pointerover', { ...evOpts, pointerId: 1, isPrimary: true }));
        target.dispatchEvent(new PointerEvent('pointermove', { ...evOpts, pointerId: 1, isPrimary: true }));
      }
      if (typeof MouseEvent === 'function') {
        target.dispatchEvent(new MouseEvent('mouseenter', evOpts));
        target.dispatchEvent(new MouseEvent('mouseover', evOpts));
        target.dispatchEvent(new MouseEvent('mousemove', evOpts));
      }
      if (typeof FocusEvent === 'function') {
        target.dispatchEvent(new FocusEvent('focusin', { bubbles: true, composed: true }));
      }
    }
    await sleepMs(140);
    await nextAnimationFrame();
  }

  function readControlActionText(el) {
    if (!el) return '';
    return [
      el.getAttribute?.('data-flow-action'),
      el.getAttribute?.('aria-label'),
      el.getAttribute?.('mattooltip'),
      el.getAttribute?.('data-tooltip'),
      el.getAttribute?.('title'),
      el.textContent,
    ]
      .filter(Boolean)
      .join(' ')
      .replace(/\s+/g, ' ')
      .trim();
  }

  function isFileUploadControl(el) {
    if (!el) return false;
    if (el.matches?.('input[type="file"]') || el.querySelector?.('input[type="file"]')) {
      return true;
    }
    const label = readControlActionText(el).toLowerCase();
    return /\b(?:upload\s+from|from\s+(?:computer|device)|choose\s+file|subir\s+(?:desde|archivo)|desde\s+tu\s+(?:ordenador|dispositivo))\b/i.test(
      label
    );
  }

  function isExcludedTileUtilityControl(el) {
    const label = readControlActionText(el).toLowerCase();
    if (!label) return false;
    return /\b(?:delete|remove|trash|download|export|share|favorite|favourite|like|dislike|report|upscale|fullscreen|expand|eliminar|borrar|quitar|descargar|compartir|denunciar|ampliar)\b/i.test(
      label
    );
  }

  function pickBestTileAttachControl(controls, role, intent) {
    const usable = controls.filter(
      (el) =>
        el &&
        !el.disabled &&
        el.getAttribute?.('aria-disabled') !== 'true' &&
        !isFileUploadControl(el) &&
        !isExcludedTileUtilityControl(el)
    );

    const patterns =
      role === 'start_frame'
        ? [
            /\b(?:start-frame|use\s+as\s+(?:start|first)\s+frame|set\s+as\s+(?:start|first)\s+frame|usar\s+como\s+fotograma\s+inicial|fotograma\s+inicial|primer\s+fotograma|start\s+frame|first\s+frame|add\s+as\s+frame|a[ñn]adir\s+como\s+fotograma)\b/i,
            ...(intent.mediaType === 'video'
              ? [/\b(?:animate|animar|create\s+video\s+from\s+image|crear\s+v[ií]deo)\b/i]
              : []),
            /\b(?:add-to-prompt|add\s+to\s+prompt|a[ñn]adir\s+a\s+(?:la\s+)?petici[oó]n|agregar\s+al?\s+prompt|use\s+in\s+prompt)\b/i,
          ]
        : [
            /\b(?:add-reference|add-to-prompt|ingredient|add\s+to\s+prompt|a[ñn]adir\s+a\s+(?:la\s+)?petici[oó]n|agregar\s+al?\s+prompt|use\s+in\s+prompt)\b/i,
            /\b(?:use\s+as\s+(?:reference|ingredient)|add\s+(?:as\s+)?(?:reference|ingredient)|usar\s+como\s+(?:referencia|ingrediente)|a[ñn]adir\s+(?:como\s+)?(?:referencia|ingrediente)|reference|referencia|ingredient|ingrediente)\b/i,
            ...(intent.mediaType === 'video' && !intent.startFrameAssetId
              ? []
              : []),
          ];

    for (const re of patterns) {
      const hit = usable.find((el) => re.test(readControlActionText(el)));
      if (hit) return hit;
    }

    const iconHit = usable.find((el) => {
      const iconName = (el.querySelector?.('mat-icon')?.textContent || '').trim().toLowerCase();
      if (role === 'start_frame' && intent.mediaType === 'video') {
        if (
          iconName === 'movie_filter' ||
          iconName === 'animation' ||
          iconName === 'auto_awesome_motion'
        ) {
          return true;
        }
      }
      return (
        iconName === 'add_photo_alternate' ||
        iconName === 'add_to_photos' ||
        iconName === 'post_add' ||
        iconName === 'playlist_add'
      );
    });
    return iconHit || null;
  }

  function findPickerOptionMatchingAsset(pickerRoots, meta) {
    for (const root of pickerRoots) {
      if (!root || typeof root.querySelectorAll !== 'function') continue;
      const items = Array.from(
        root.querySelectorAll(
          '[data-asset-id], [data-flow-asset-id], [data-media-id], [data-flowbeam-asset-id], [role="option"], [role="gridcell"], [role="listitem"], [role="menuitem"], button, [role="button"], figure, flow-grid-tile-container, img'
        )
      ).filter((el) => !isFileUploadControl(el));

      // 1. Direct ID attribute match
      const byId = items.find((el) => {
        const attrs = [
          el.getAttribute?.('data-asset-id'),
          el.getAttribute?.('data-flow-asset-id'),
          el.getAttribute?.('data-media-id'),
          el.getAttribute?.('data-flowbeam-asset-id'),
          el.getAttribute?.('data-id'),
        ]
          .filter(Boolean)
          .map((v) => String(v).replace(/[^A-Za-z0-9_-]/g, ''));
        return (
          attrs.includes(meta.assetId) ||
          (Boolean(meta.mediaId) && attrs.includes(meta.mediaId.replace(/[^A-Za-z0-9_-]/g, '')))
        );
      });
      if (byId) {
        return byId.closest?.('button, [role="option"], [role="menuitem"], [role="button"]') || byId;
      }

      // 2. Thumbnail URL / UUID match
      if (meta.uuidFromSrc || meta.canonicalSrc) {
        const lowerUuid = meta.uuidFromSrc ? meta.uuidFromSrc.toLowerCase() : '';
        const bySrc = items.find((el) => {
          const img = el.matches?.('img') ? el : el.querySelector?.('img');
          const candidateSrc = img?.currentSrc || img?.src || img?.getAttribute?.('src') || '';
          const styleBg = el.getAttribute?.('style') || '';
          if (
            lowerUuid &&
            (candidateSrc.toLowerCase().includes(lowerUuid) || styleBg.toLowerCase().includes(lowerUuid))
          ) {
            return true;
          }
          if (meta.canonicalSrc && candidateSrc) {
            return normalizeMediaSeedUrl(candidateSrc) === meta.canonicalSrc;
          }
          return false;
        });
        if (bySrc) {
          return bySrc.closest?.('button, [role="option"], [role="menuitem"], [role="button"]') || bySrc;
        }
      }

      // 3. Non-generic title / prompt label match
      if (meta.title && !isGenericGeneratedAriaLabel(meta.title)) {
        const targetTitle = meta.title.toLowerCase();
        const byTitle = items.find((el) => {
          const txt = [
            el.getAttribute?.('aria-label'),
            el.getAttribute?.('data-prompt'),
            el.getAttribute?.('alt'),
            el.querySelector?.('img')?.getAttribute?.('alt'),
            el.textContent,
          ]
            .filter(Boolean)
            .join(' ')
            .replace(/\s+/g, ' ')
            .trim()
            .toLowerCase();
          return txt === targetTitle || (targetTitle.length >= 12 && txt.includes(targetTitle));
        });
        if (byTitle) {
          return byTitle.closest?.('button, [role="option"], [role="menuitem"], [role="button"]') || byTitle;
        }
      }
    }
    return null;
  }

  function findComposerAttachmentTrigger(composerRoot, role) {
    if (!composerRoot || typeof composerRoot.querySelectorAll !== 'function') {
      return null;
    }
    const candidates = Array.from(
      composerRoot.querySelectorAll(
        'button, [role="button"], [data-flow-slot], [data-testid*="start-frame" i], [data-testid*="add-frame" i], [data-testid*="ingredient" i], [data-testid*="reference" i]'
      )
    ).filter((el) => {
      if (el.disabled || el.getAttribute?.('aria-disabled') === 'true') return false;
      if (el.closest?.('.direct-command-chip, .settings-trigger-button')) return false;
      if (el.classList?.contains('settings-trigger-button') || el.classList?.contains('generate-icon-button')) {
        return false;
      }
      if (isFileUploadControl(el)) return false;
      const lbl = readControlActionText(el).toLowerCase();
      if (
        lbl.includes('settings trigger') ||
        lbl.includes('start generation') ||
        lbl.includes('iniciar generaci') ||
        lbl.includes('clear prompt') ||
        isRemovableAttachmentButtonLabel(lbl)
      ) {
        return false;
      }
      return true;
    });

    const specificRe =
      role === 'start_frame'
        ? /\b(?:start[-_\s]?frame|first[-_\s]?frame|opening[-_\s]?frame|add[-_\s]?frame|fotograma\s+inicial|primer\s+fotograma|a[ñn]adir\s+fotograma)\b/i
        : /\b(?:add[-_\s]?ingredient|ingredients?|add[-_\s]?reference|references?|add[-_\s]?image|add\s+to\s+prompt|a[ñn]adir\s+ingrediente|ingredientes?|a[ñn]adir\s+referencia|referencias?|a[ñn]adir\s+imagen)\b/i;

    const specificHit = candidates.find((el) => {
      const slotAttr = (el.getAttribute?.('data-flow-slot') || el.getAttribute?.('data-testid') || '').toLowerCase();
      return specificRe.test(slotAttr) || specificRe.test(readControlActionText(el));
    });
    if (specificHit) return specificHit;

    return (
      candidates.find((el) => {
        const lbl = readControlActionText(el);
        if (/\b(?:add\s+media|add\s+asset|attach|add\s+to\s+prompt|adjuntar|a[ñn]adir)\b/i.test(lbl)) {
          return true;
        }
        const trimmed = (el.textContent || '').trim();
        if (trimmed === '+') return true;
        const iconTxt = (el.querySelector?.('mat-icon')?.textContent || '').trim().toLowerCase();
        return (
          iconTxt === 'add' ||
          iconTxt === 'add_circle' ||
          iconTxt === 'add_photo_alternate' ||
          iconTxt === 'attach_file'
        );
      }) || null
    );
  }

  async function attachSingleProjectCardToComposer(card, meta, role, intent) {
    const initialComposer = findComposerContainer();
    const beforeSnap = readComposerAttachmentSnapshot(initialComposer);

    const isNowAttached = async () => {
      await nextAnimationFrame();
      const nowSnap = readComposerAttachmentSnapshot(findComposerContainer());
      return (
        nowSnap.count > beforeSnap.count ||
        (!beforeSnap.matchesAsset(meta) && nowSnap.matchesAsset(meta))
      );
    };

    const waitForAttachmentVerification = async (ticks = 8, intervalMs = 110) => {
      for (let t = 0; t < ticks; t += 1) {
        if (await isNowAttached()) return true;
        await sleepMs(intervalMs);
      }
      return isNowAttached();
    };

    // 1. Tile hover / action button (or tile overflow "More" menu)
    await revealTileHoverControls(card);
    const cardButtons = Array.from(card.querySelectorAll?.('button, [role="button"]') || []);
    const directTileBtn = pickBestTileAttachControl(cardButtons, role, intent);
    if (directTileBtn) {
      clickAngularControl(directTileBtn);
      if (await waitForAttachmentVerification()) {
        return { ok: true, method: 'tile_action' };
      }
    } else {
      const moreMenuBtn = cardButtons.find((btn) => {
        const iconTxt = (btn.querySelector?.('mat-icon')?.textContent || '').trim().toLowerCase();
        const lbl = readControlActionText(btn).toLowerCase();
        return (
          iconTxt === 'more_vert' ||
          iconTxt === 'more_horiz' ||
          /\b(?:more\s+options|more\s+actions|m[aá]s\s+opciones|m[aá]s\s+acciones)\b/i.test(lbl)
        );
      });
      if (moreMenuBtn) {
        clickAngularControl(moreMenuBtn);
        await sleepMs(180);
        const menuControls = Array.from(
          document.querySelectorAll('.cdk-overlay-pane [role="menuitem"], .cdk-overlay-pane button')
        );
        const menuHit = pickBestTileAttachControl(menuControls, role, intent);
        if (menuHit) {
          clickAngularControl(menuHit);
          if (await waitForAttachmentVerification()) {
            return { ok: true, method: 'tile_menu' };
          }
        } else {
          (document.activeElement || document.body).dispatchEvent(
            new KeyboardEvent('keydown', { key: 'Escape', code: 'Escape', bubbles: true, cancelable: true })
          );
          await sleepMs(120);
        }
      }
    }

    // 2. Composer "+" / "Add frame" / "Start frame" / "Ingredients" picker or armed slot
    const composerTrigger = findComposerAttachmentTrigger(findComposerContainer(), role);
    if (composerTrigger) {
      const preExistingOverlays = new Set(
        document.querySelectorAll('.cdk-overlay-pane, [role="dialog"], [data-flow-asset-picker]')
      );
      clickAngularControl(composerTrigger);
      await sleepMs(220);
      await nextAnimationFrame();

      // Check for intermediate submenu ("From project" / "Start frame" / "Ingredients", never OS file upload)
      const submenuItems = Array.from(
        document.querySelectorAll('.cdk-overlay-pane [role="menuitem"], .cdk-overlay-pane button')
      ).filter((el) => !isFileUploadControl(el));
      const projectSubmenu = submenuItems.find((el) => {
        const lbl = readControlActionText(el);
        return /\b(?:from\s+project|select\s+from\s+project|project\s+assets?|library|desde\s+el\s+proyecto|activos\s+del\s+proyecto|galer[ií]a)\b/i.test(
          lbl
        );
      });
      if (projectSubmenu) {
        clickAngularControl(projectSubmenu);
        await sleepMs(240);
        await nextAnimationFrame();
      }

      const currentOverlays = Array.from(
        document.querySelectorAll(
          '.cdk-overlay-pane, [role="dialog"], [role="listbox"], [data-flow-asset-picker], [class*="asset-picker" i], [class*="media-picker" i]'
        )
      );
      const newOverlays = currentOverlays.filter((el) => !preExistingOverlays.has(el));
      const pickerRoots = newOverlays.length > 0 ? [...newOverlays.reverse()] : currentOverlays;

      const pickerHit = findPickerOptionMatchingAsset(pickerRoots, meta);
      if (pickerHit) {
        clickAngularControl(pickerHit);
        await sleepMs(200);
        const confirmBtn = pickerRoots
          .flatMap((root) => Array.from(root.querySelectorAll('button')))
          .find((btn) =>
            /^\s*(?:add|select|use|confirm|done|apply|a[ñn]adir|seleccionar|usar|confirmar|listo)\s*$/i.test(
              (btn.textContent || btn.getAttribute('aria-label') || '').trim()
            )
          );
        if (confirmBtn && !confirmBtn.disabled) {
          clickAngularControl(confirmBtn);
          await sleepMs(180);
        }
        if (await waitForAttachmentVerification()) {
          await clearCdkBackdrops();
          return { ok: true, method: 'composer_picker' };
        }
      } else if (newOverlays.length === 0) {
        // Canvas-selection mode: composer slot armed selection directly from project grid tile
        const canvasClickTarget =
          card.querySelector?.('flow-image-tile, img, [role="button"]') || card;
        clickAngularControl(canvasClickTarget);
        if (await waitForAttachmentVerification()) {
          return { ok: true, method: 'armed_canvas_select' };
        }
      }

      (document.activeElement || document.body).dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Escape', code: 'Escape', bubbles: true, cancelable: true })
      );
      await clearCdkBackdrops();
    }

    // 3. HTML5 Drag-and-Drop onto composer dropzone / slot
    const dropTarget =
      findComposerAttachmentTrigger(findComposerContainer(), role) ||
      findComposerContainer() ||
      findComposerInput();
    if (dropTarget && typeof DragEvent === 'function') {
      try {
        const dt = typeof DataTransfer === 'function' ? new DataTransfer() : null;
        if (dt) {
          dt.setData('application/x-flow-asset-id', meta.assetId);
          if (meta.src) {
            dt.setData('text/uri-list', meta.src);
            dt.setData('text/plain', meta.src);
          } else {
            dt.setData('text/plain', meta.assetId);
          }
        }
        const dragSource = card.querySelector?.('[draggable="true"], img') || card;
        const dragInit = { bubbles: true, cancelable: true, composed: true, dataTransfer: dt };
        dragSource.dispatchEvent(new DragEvent('dragstart', dragInit));
        dropTarget.dispatchEvent(new DragEvent('dragenter', dragInit));
        dropTarget.dispatchEvent(new DragEvent('dragover', dragInit));
        dropTarget.dispatchEvent(new DragEvent('drop', dragInit));
        dragSource.dispatchEvent(new DragEvent('dragend', dragInit));
        if (await waitForAttachmentVerification(5, 100)) {
          return { ok: true, method: 'drag_drop' };
        }
      } catch {
        // DragEvent synthesis unsupported in restricted environments; continue to fail-closed error
      }
    }

    const roleLabel = role === 'start_frame' ? 'start-frame' : 'reference ingredient';
    return {
      ok: false,
      code: 'ASSET_ATTACHMENT_FAILED',
      error: `Located ${roleLabel} asset "${meta.assetId}" on the Flow project canvas, but could not verify an attachment chip or thumbnail in the prompt composer. Refusing unanchored generation.`,
    };
  }

  async function attachProjectAssetsToComposer(intent) {
    const queue = [];
    if (intent.startFrameAssetId) {
      queue.push({ assetId: intent.startFrameAssetId, role: 'start_frame' });
    }
    if (Array.isArray(intent.referenceAssetIds)) {
      for (const refId of intent.referenceAssetIds) {
        queue.push({ assetId: refId, role: 'reference' });
      }
    }
    if (queue.length === 0) {
      return { ok: true, attachedCount: 0 };
    }

    for (const item of queue) {
      const card = await locateProjectCardOnGrid(item.assetId);
      if (!card) {
        const missingCode =
          item.role === 'start_frame' ? 'START_FRAME_NOT_FOUND' : 'REFERENCE_ASSET_NOT_FOUND';
        const missingLabel =
          item.role === 'start_frame' ? 'Start-frame asset' : 'Reference ingredient asset';
        return {
          ok: false,
          code: missingCode,
          error: `${missingLabel} "${item.assetId}" was not found in the active Flow project canvas. Refusing unanchored generation to protect credits.`,
        };
      }

      const meta = extractMountedCardMeta(card, item.assetId);
      const attached = await attachSingleProjectCardToComposer(card, meta, item.role, intent);
      if (!attached.ok) {
        return attached;
      }
    }

    return { ok: true, attachedCount: queue.length };
  }

  async function populateComposerFields(intent) {
    await ensureFlowProjectCanvasOpen();
    await closeDockedAgentPanelIfOpen();
    await clearComposerMediaAttachments();

    const wantsAssetAttachment = Boolean(
      intent.startFrameAssetId ||
        (Array.isArray(intent.referenceAssetIds) && intent.referenceAssetIds.length > 0)
    );
    const expectedCommand =
      intent.mediaType === 'image'
        ? 'image'
        : intent.startFrameAssetId
          ? 'animate'
          : 'video';

    const agentFirst = isAgentFirstComposer();
    let chipReady = false;
    if (agentFirst) {
      chipReady = await ensureAgentFirstDirectCommand(intent);
      if (wantsAssetAttachment) {
        const attachRes = await attachProjectAssetsToComposer(intent);
        if (!attachRes.ok) {
          return attachRes;
        }
        chipReady = chipReady || hasActiveDirectCommandChip(expectedCommand) || hasActiveDirectCommandChip();
      }
    } else {
      await ensureManualComposerMode();
    }
    await nextAnimationFrame();

    // If .settings-trigger-button is already present (e.g. classic composer or persistent direct mode), allow configuring it directly
    const handledByOverlay = await configureAngularSettingsOverlay(intent, agentFirst && chipReady);

    if (agentFirst && !chipReady && !handledByOverlay) {
      const onProject = /\/project\//i.test(globalThis.location?.pathname || '');
      const hasSettings = Boolean(document.querySelector('.settings-trigger-button, button[aria-label="Settings trigger" i]'));
      const hasAgentPanel = Boolean(document.querySelector('flow-agent-panel'));
      const visibleBtns = Array.from(document.querySelectorAll('button'))
        .map((b) => (b.getAttribute('aria-label') || b.textContent || '').replace(/\s+/g, ' ').trim())
        .filter((s) => s.length > 0 && s.length < 40)
        .slice(0, 18)
        .join(' | ');
      return {
        ok: false,
        error: `Direct /${intent.mediaType === 'image' ? 'image' : 'video'} mode is not active (onProject=${onProject}, settingsBtn=${hasSettings}, agentPanel=${hasAgentPanel}, focused=${document.hasFocus()}, buttons=[${visibleBtns}]). Type /video once in the Flow prompt box or keep a Flow project open.`,
      };
    }

    if (!handledByOverlay) {
      // Legacy / flat DOM controls fallback
      const modeButtons = document.querySelectorAll('button, [role="tab"], [role="radio"]');
      for (const btn of modeButtons) {
        const txt = (btn.textContent || btn.getAttribute('aria-label') || '').trim().toLowerCase();
        if (intent.mediaType === 'image' && (txt === 'image' || txt === 'images' || txt === 'imagen')) {
          if (btn.getAttribute('aria-selected') !== 'true' && btn.getAttribute('aria-pressed') !== 'true') {
            triggerRealClick(btn);
          }
          break;
        }
        if (intent.mediaType === 'video' && (txt === 'video' || txt === 'videos' || txt === 'vídeo')) {
          if (btn.getAttribute('aria-selected') !== 'true' && btn.getAttribute('aria-pressed') !== 'true') {
            triggerRealClick(btn);
          }
          break;
        }
      }

      if (intent.model) {
        const modelOption = Array.from(
          document.querySelectorAll('[data-flow-model], [role="option"], [role="menuitemradio"], button')
        ).find((el) => {
          const name = (el.getAttribute('data-flow-model') || el.textContent || '').trim().toLowerCase();
          return name === intent.model.toLowerCase() && !name.includes('deprecated');
        });
        if (modelOption) {
          triggerRealClick(modelOption);
        }
      }

      if (intent.aspectRatio) {
        const ratioBtn = Array.from(document.querySelectorAll('button, [role="radio"], [role="option"]')).find(
          (el) => (el.textContent || el.getAttribute('aria-label') || '').includes(intent.aspectRatio)
        );
        if (ratioBtn) {
          triggerRealClick(ratioBtn);
        }
      }
    }

    if (!agentFirst && wantsAssetAttachment) {
      const attachRes = await attachProjectAssetsToComposer(intent);
      if (!attachRes.ok) {
        return attachRes;
      }
    }

    await nextAnimationFrame();
    const input = findComposerInput();
    if (!input) {
      return {
        ok: false,
        error: 'Flow prompt composer is not open. Open a project on https://flow.google.com/ first.',
      };
    }

    if (input instanceof HTMLTextAreaElement || input instanceof HTMLInputElement) {
      input.focus();
      const proto = input instanceof HTMLTextAreaElement
        ? HTMLTextAreaElement.prototype
        : HTMLInputElement.prototype;
      const nativeSetter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
      if (nativeSetter) {
        nativeSetter.call(input, intent.prompt);
      } else {
        input.value = intent.prompt;
      }
      input.dispatchEvent(new InputEvent('input', { bubbles: true, inputType: 'insertText', data: intent.prompt }));
      input.dispatchEvent(new Event('change', { bubbles: true }));
    } else {
      // 1. Primary path: dispatch real ProseMirror EditorView transaction or MAIN-world ClipboardEvent('paste') (preserves .direct-command-chip & inline chips even when unfocused!)
      const pmSet = await callProseMirrorBridge('set_prompt', intent.prompt);
      lastPmSetDiag = pmSet?.ok
        ? `ok:${pmSet.method || 'pm'}(pos=${pmSet.insertStart ?? 1},len=${pmSet.docTextLen ?? 0})`
        : `err(${pmSet?.reason || 'none'})`;
      const probePrefix = intent.prompt.slice(0, 20).trim();
      if (!pmSet?.ok || !(input.textContent || '').includes(probePrefix)) {
        triggerRealClick(input);
        input.focus();
        const inlineChips = input.querySelectorAll?.(
          '.direct-command-chip, .attachment-chip, .ingredient-chip, .reference-chip, .frame-chip, [data-flow-attached-asset]'
        );
        const lastChip = inlineChips && inlineChips.length > 0 ? inlineChips[inlineChips.length - 1] : null;
        if (lastChip) {
          // Never call input.replaceChildren() when inline command or attachment chips live inside ProseMirror!
          let chipRoot = lastChip;
          while (
            chipRoot.parentElement &&
            chipRoot.parentElement !== input &&
            chipRoot.parentElement.tagName?.toLowerCase() !== 'p'
          ) {
            chipRoot = chipRoot.parentElement;
          }
          while (chipRoot.nextSibling) {
            chipRoot.nextSibling.remove();
          }
          chipRoot.parentNode.appendChild(document.createTextNode(` ${intent.prompt}`));
          input.dispatchEvent(
            new InputEvent('input', {
              bubbles: true,
              composed: true,
              inputType: 'insertText',
              data: intent.prompt,
            })
          );
        } else {
          setEditableText(input, intent.prompt);
        }
      }
    }

    await sleepMs(250);
    await nextAnimationFrame();
    return { ok: true };
  }

  function readComposerCreditQuote(intent, liveModels) {
    const quoteAttrNode = document.querySelector('[data-flow-credit-quote]');
    if (quoteAttrNode) {
      const val = parseIntegerFromText(quoteAttrNode.getAttribute('data-flow-credit-quote'));
      if (val !== null) {
        return { quotedCredits: val, source: 'dom_quote_attribute' };
      }
    }

    const domQuote = scanCreditQuoteFromRoot(document);
    if (domQuote) {
      return domQuote;
    }

    if (lastOverlayQuotedCredits && Number.isFinite(lastOverlayQuotedCredits.quotedCredits)) {
      return lastOverlayQuotedCredits;
    }

    if (intent.model && Object.hasOwn(liveModels, intent.model)) {
      return { quotedCredits: liveModels[intent.model], source: 'live_model_table' };
    }

    if (intent.mediaType === 'image') {
      return { quotedCredits: 0, source: 'image_zero_credit_default' };
    }

    return { quotedCredits: null, source: 'unavailable' };
  }

  async function ensureProjectGridView() {
    const closeOrBackBtn = document.querySelector(
      'button[aria-label="Back button to go to previous page" i], .cdk-overlay-pane button[aria-label="Close" i], .cdk-overlay-pane button[aria-label*="cerrar" i]'
    );
    if (closeOrBackBtn && isElementVisibleInViewport(closeOrBackBtn, 12, 12)) {
      clickAngularControl(closeOrBackBtn);
      await sleepMs(300);
      await nextAnimationFrame();
    }
  }

  async function handleFlowQuote(intent) {
    await ensureProjectGridView();
    const status = await scrapeFlowStatus();
    if (status.tabState !== 'connected') {
      return {
        ok: false,
        code: status.tabState.toUpperCase(),
        error: `Google Flow tab is ${status.tabState}; resolve in browser before quoting.`,
        status,
      };
    }

    const populated = await populateComposerFields(intent);
    if (!populated.ok) {
      return {
        ok: false,
        code: populated.code || 'COMPOSER_NOT_FOUND',
        error: populated.error,
        status,
      };
    }

    if (
      intent.mediaType === 'video' &&
      lastOverlayActiveModel &&
      /\b(?:nano\s*banana|imagen)\b/i.test(lastOverlayActiveModel)
    ) {
      return {
        ok: false,
        code: 'VIDEO_MODE_NOT_ACTIVE',
        error: `Flow composer stayed on image model "${lastOverlayActiveModel}" instead of switching to Video (${intent.model || 'Veo'}).`,
        status,
      };
    }

    const refreshedModels = extractLiveModels();
    const quote = readComposerCreditQuote(intent, refreshedModels);
    if (quote.quotedCredits === null) {
      return {
        ok: false,
        code: 'QUOTE_UNREADABLE',
        error: 'Could not verify credit cost from Flow composer DOM; refusing blind spend.',
        status,
      };
    }

    const activeDirectChip = readChipLabelWithoutIcons(findActiveDirectCommandChip()) || 'none';
    const liveInput = findComposerInput();
    const liveSubmitBtn = findGenerateButton();
    const mainWorld = await callProseMirrorBridge('inspect_composer', '');

    return {
      ok: true,
      quotedCredits: quote.quotedCredits,
      quoteSource: quote.source,
      maxCredits: intent.maxCredits,
      withinBudget: quote.quotedCredits <= intent.maxCredits,
      manualModeConfirmed: true,
      activeDirectChip,
      composerDiag: {
        pmSet: lastPmSetDiag,
        editorTag: liveInput?.tagName?.toLowerCase() || 'none',
        editorTextLen: (liveInput?.textContent || liveInput?.value || '').length,
        submitBtnReady: Boolean(liveSubmitBtn),
        submitBtnLabel: liveSubmitBtn
          ? (liveSubmitBtn.getAttribute('aria-label') || liveSubmitBtn.textContent || '')
              .replace(/\s+/g, ' ')
              .trim()
              .slice(0, 32)
          : 'none',
        mainWorld,
      },
      model: lastOverlayActiveModel || intent.model,
      mediaType: intent.mediaType,
      status: { ...status, modelsLive: refreshedModels },
    };
  }

  let lastPmSetDiag = 'not_run';

  const FLOW_CUSTOM_TILE_RE =
    /^flow-(?!error|agent|prompt|composer|header|nav|rail|sidenav|banner|retention|editable|footer|menu|settings|toolbar|tooltip|icon|button|chip|dialog|modal)[a-z0-9-]*(?:tile|card|image|photo|media|asset|item|output|result)[a-z0-9-]*$/;

  function isFlowCustomTileTag(tagLower) {
    return Boolean(tagLower && FLOW_CUSTOM_TILE_RE.test(tagLower));
  }

  function findGenerateButton() {
    const explicitSelector =
      'button[data-flow-generate], button[data-testid*="generate" i], button.generate-icon-button, button[aria-label="Start generation" i], button[aria-label*="Iniciar generaci" i], button[aria-label="Create" i], button[aria-label^="Create " i], button[aria-label^="Generate" i]';
    const composerRoot = findComposerContainer();
    const isExcludedSubmitContext = (btn) => {
      if (
        !btn ||
        btn.disabled ||
        btn.getAttribute('aria-disabled') === 'true' ||
        btn.classList?.contains('mat-mdc-button-disabled')
      ) {
        return true;
      }
      if (btn.classList?.contains('settings-trigger-button')) return true;
      if (
        btn.closest?.(
          'flow-chat-feed, flow-chat-request-bubble, flow-chat-media-gallery, flow-video-tile, flow-image-tile, flow-collection-tile, flow-grid-tile-container, flow-agent-panel, flow-agent-centric-nav-rail, flow-agent-session-nav-list, flow-banner, flow-retention-optin-banner, header, nav, .cdk-overlay-pane, .direct-command-chip'
        )
      ) {
        return true;
      }
      const parentTag = btn.parentElement?.tagName?.toLowerCase() || '';
      if (isFlowCustomTileTag(parentTag)) return true;
      return false;
    };

    const pickBottomMostVisible = (list) => {
      const visible = list.filter((b) => isElementVisibleInViewport(b, 12, 12));
      const pool = visible.length > 0 ? visible : list;
      if (pool.length === 0) return null;
      return pool.sort((a, b) => {
        const ra = typeof a.getBoundingClientRect === 'function' ? a.getBoundingClientRect().top : 0;
        const rb = typeof b.getBoundingClientRect === 'function' ? b.getBoundingClientRect().top : 0;
        return rb - ra;
      })[0];
    };

    const matchesSubmitButton = (btn, insideComposer) => {
      if (isExcludedSubmitContext(btn)) return false;
      const icons = Array.from(btn.querySelectorAll('mat-icon')).map((i) =>
        (i.textContent || '').trim().toLowerCase()
      );
      const iconSubmitNames = insideComposer
        ? new Set(['arrow_forward', 'arrow_upward', 'send', 'north'])
        : new Set(['arrow_forward', 'arrow_upward', 'send']);
      const rawLabel = (btn.getAttribute('aria-label') || btn.textContent || '').trim().toLowerCase();
      if (
        rawLabel.includes('settings') ||
        rawLabel.includes('expand') ||
        rawLabel.includes('agent') ||
        rawLabel.includes('add ') ||
        rawLabel.includes('attach') ||
        rawLabel.includes('ingredient') ||
        rawLabel.includes('reference') ||
        rawLabel.includes('start frame') ||
        rawLabel.includes('clear') ||
        rawLabel.includes('remove') ||
        rawLabel.includes('close')
      ) {
        return false;
      }
      if (
        icons.some((name) => iconSubmitNames.has(name)) &&
        (insideComposer || isElementVisibleInViewport(btn, 16, 16))
      ) {
        return true;
      }
      return (
        rawLabel === 'generate' ||
        rawLabel === 'generar' ||
        rawLabel === 'create' ||
        rawLabel === 'crear' ||
        rawLabel === 'start generation' ||
        rawLabel.startsWith('generate ') ||
        rawLabel.startsWith('generar ') ||
        rawLabel.includes('create video') ||
        rawLabel.includes('create image')
      );
    };

    if (composerRoot && typeof composerRoot.querySelectorAll === 'function') {
      const composerExplicit = pickBottomMostVisible(
        Array.from(composerRoot.querySelectorAll(explicitSelector)).filter(
          (btn) => !isExcludedSubmitContext(btn)
        )
      );
      if (composerExplicit) return composerExplicit;

      const composerButtons = Array.from(composerRoot.querySelectorAll('button, [role="button"]'));
      for (let idx = composerButtons.length - 1; idx >= 0; idx -= 1) {
        if (matchesSubmitButton(composerButtons[idx], true)) {
          return composerButtons[idx];
        }
      }
    }

    const explicitGlobal = pickBottomMostVisible(
      Array.from(document.querySelectorAll(explicitSelector)).filter(
        (btn) => !isExcludedSubmitContext(btn)
      )
    );
    if (explicitGlobal) {
      return explicitGlobal;
    }

    const allMatches = Array.from(document.querySelectorAll('main button, form button, button')).filter(
      (btn) => matchesSubmitButton(btn, false)
    );
    return pickBottomMostVisible(allMatches);
  }

  function normalizeMediaSeedUrl(rawSrc) {
    if (!rawSrc) return '';
    const str = String(rawSrc);
    if (str.startsWith('data:image/')) {
      return `data-img:${str.length}:${str.slice(0, 64)}:${str.slice(-48)}`;
    }
    try {
      const u = new URL(str, globalThis.location?.origin || 'https://flow.google.com');
      if (u.protocol === 'blob:') return str;
      return `${u.origin}${u.pathname}`;
    } catch {
      return str.split('?')[0];
    }
  }

  function isGenericGeneratedAriaLabel(label) {
    if (!label) return true;
    return /^(?:generated\s+(?:video|image|media|clip)|video\s+generado|imagen\s+generada)$/i.test(
      label.trim()
    );
  }

  function findFlowCanvasTileElements(composerRoot = null) {
    const seen = new Set();
    const out = [];
    const pushCandidate = (el) => {
      if (!el || seen.has(el)) return;
      if (isElementInsideComposerOrOverlay(el, composerRoot)) return;
      if (el.matches?.('flow-error-tile') || el.querySelector?.('flow-error-tile')) return;
      seen.add(el);
      out.push(el);
    };

    document
      .querySelectorAll(
        'flow-grid-tile-container, flow-image-tile, flow-video-tile, flow-collection-tile, flow-chat-media-gallery figure, flow-chat-media-gallery [data-media-id], [data-asset-id], [data-flow-asset-id], [data-media-id], [data-flowbeam-asset-id], article[data-id], [data-testid*="asset-card" i], main figure'
      )
      .forEach(pushCandidate);

    const customScope = document.querySelector('main, app-root') || document.body;
    if (customScope && typeof customScope.getElementsByTagName === 'function') {
      const allEls = customScope.getElementsByTagName('*');
      const maxScan = Math.min(allEls.length, 4000);
      for (let i = 0; i < maxScan; i += 1) {
        const el = allEls[i];
        const tag = el.tagName?.toLowerCase() || '';
        if (tag.startsWith('flow-') && isFlowCustomTileTag(tag)) {
          pushCandidate(el);
        }
      }
    }
    return out;
  }

  function getFlowGridScrollContainers() {
    const found = new Set();
    const composerRoot = findComposerContainer();
    const isScrollableCanvasBox = (el, minDelta = 24) => {
      if (!el || el === document.body || el === document.documentElement) return false;
      if (
        el.closest?.(
          'flow-agent-panel, flow-agent-centric-nav-rail, flow-agent-session-nav-list, .cdk-overlay-pane, header, nav'
        )
      ) {
        return false;
      }
      if (composerRoot && typeof composerRoot.contains === 'function' && composerRoot.contains(el)) {
        return false;
      }
      if (el.scrollHeight <= (el.clientHeight || 0) + minDelta) return false;
      if (
        el.classList?.contains('page-container') ||
        el.matches?.('cdk-virtual-scroll-viewport, [cdkscrollable], flow-chat-feed')
      ) {
        return true;
      }
      const oy =
        typeof globalThis.getComputedStyle === 'function'
          ? globalThis.getComputedStyle(el).overflowY
          : 'auto';
      return oy === 'auto' || oy === 'scroll' || oy === 'overlay';
    };

    document
      .querySelectorAll('.page-container, cdk-virtual-scroll-viewport, [cdkscrollable], flow-chat-feed')
      .forEach((el) => {
        if (isScrollableCanvasBox(el, 24)) {
          found.add(el);
        }
      });

    const sampleTiles = findFlowCanvasTileElements(composerRoot).slice(0, 6);
    for (const tile of sampleTiles) {
      let cur = tile?.parentElement || null;
      while (cur && cur !== document.body) {
        if (isScrollableCanvasBox(cur, 24)) {
          found.add(cur);
        }
        cur = cur.parentElement;
      }
    }

    if (found.size === 0) {
      const fallbacks = document.querySelectorAll('main, main div, app-root div, app-root section');
      const maxCheck = Math.min(fallbacks.length, 300);
      for (let i = 0; i < maxCheck; i += 1) {
        if (isScrollableCanvasBox(fallbacks[i], 48)) {
          found.add(fallbacks[i]);
        }
      }
    }

    if (
      found.size === 0 &&
      document.scrollingElement &&
      document.scrollingElement.scrollHeight > (document.scrollingElement.clientHeight || 0) + 48
    ) {
      found.add(document.scrollingElement);
    }

    return Array.from(found);
  }

  function isCanvasGridElement(el) {
    if (!el) return false;
    if (
      el.closest?.(
        'flow-agent-centric-nav-rail, flow-agent-session-nav-list, flow-agent-session-thumbnail, flow-editable-text, flow-banner, flow-retention-optin-banner, header, nav'
      )
    ) {
      return false;
    }
    const tag = el.tagName?.toLowerCase() || '';
    if (isFlowCustomTileTag(tag)) return true;
    return Boolean(
      el.closest?.(
        'flow-grid-tile-container, flow-video-tile, flow-image-tile, flow-collection-tile, flow-chat-media-gallery, .page-container, cdk-virtual-scroll-viewport, [cdkscrollable]'
      )
    );
  }

  function isElementInsideComposerOrOverlay(el, composerRoot = null) {
    if (!el) return false;
    if (
      el.closest?.(
        '[data-flow-composer], flow-base-prompt-box, flow-prompt-box, flow-composer, flow-agent-panel, flow-agent-centric-nav-rail, flow-agent-session-nav-list, flow-agent-session-thumbnail, flow-editable-text, flow-banner, flow-retention-optin-banner, mat-sidenav, aside, header, nav, .cdk-overlay-pane, .direct-command-chip, .attachment-chip, .ingredient-chip, .reference-chip, .frame-chip'
      )
    ) {
      return true;
    }
    if (isCanvasGridElement(el)) {
      return false;
    }
    return Boolean(
      composerRoot && typeof composerRoot.contains === 'function' && composerRoot.contains(el)
    );
  }

  function parseBestSrcsetUrl(srcset) {
    if (!srcset) return '';
    const entries = String(srcset)
      .split(',')
      .map((part) => part.trim().split(/\s+/)[0])
      .filter(Boolean);
    return entries.length > 0 ? entries[entries.length - 1] : '';
  }

  function readDirectImageUrl(root) {
    if (!root) return '';
    const rootsToInspect = [root];
    if (root.shadowRoot) rootsToInspect.push(root.shadowRoot);
    if (typeof root.querySelectorAll === 'function') {
      const descendants = root.querySelectorAll('*');
      const cap = Math.min(descendants.length, 40);
      for (let i = 0; i < cap; i += 1) {
        if (descendants[i].shadowRoot) {
          rootsToInspect.push(descendants[i].shadowRoot);
        }
      }
    }

    for (const scope of rootsToInspect) {
      const imgs = scope.matches?.('img')
        ? [scope]
        : Array.from(scope.querySelectorAll?.('img, source[srcset]') || []);
      for (const node of imgs) {
        const s = (
          node.currentSrc ||
          node.src ||
          node.getAttribute?.('src') ||
          parseBestSrcsetUrl(node.getAttribute?.('srcset')) ||
          ''
        ).trim();
        if (s && s !== 'data:,') return s;
      }

      const styledNodes = [
        ...(scope.getAttribute ? [scope] : []),
        ...Array.from(scope.querySelectorAll?.('[style*="background-image" i]') || []),
      ];
      for (const node of styledNodes) {
        const st = node.getAttribute?.('style') || '';
        const m = /url\(["']?([^"')]+)["']?\)/i.exec(st);
        if (m?.[1] && m[1] !== 'data:,') return m[1].trim();
      }
    }
    return '';
  }

  async function scrapeVisibleAssetCardsOnce(limit = 40, globalAssignedIds = null) {
    const composerRoot = findComposerContainer();
    const rawExplicitCards = findFlowCanvasTileElements(composerRoot);

    // Deduplicate nested custom tile elements (e.g., flow-image-tile or flow-collection-tile inside flow-grid-tile-container)
    const explicitCards = rawExplicitCards.filter(
      (card) =>
        !rawExplicitCards.some(
          (other) => other !== card && typeof other.contains === 'function' && other.contains(card)
        )
    );

    const coveredMedia = new Set();
    for (const card of explicitCards) {
      if (card.matches?.('video, img')) {
        coveredMedia.add(card);
      }
      card.querySelectorAll?.('video, img').forEach((m) => coveredMedia.add(m));
    }

    const standaloneVideos = Array.from(document.querySelectorAll('main video, video')).filter(
      (v) =>
        !coveredMedia.has(v) &&
        !isElementInsideComposerOrOverlay(v, composerRoot) &&
        Boolean(v.currentSrc || v.src)
    );

    const standaloneImages = Array.from(document.querySelectorAll('main img, img')).filter((img) => {
      if (coveredMedia.has(img)) return false;
      if (isElementInsideComposerOrOverlay(img, composerRoot)) return false;
      if (img.closest?.('header, nav, button, [role="button"], [role="menuitem"]')) return false;
      const s = (
        img.currentSrc ||
        img.src ||
        img.getAttribute('src') ||
        parseBestSrcsetUrl(img.getAttribute('srcset')) ||
        ''
      ).trim();
      if (!s || s === 'data:,') return false;
      const rect =
        typeof img.getBoundingClientRect === 'function'
          ? img.getBoundingClientRect()
          : { width: img.width || 0, height: img.height || 0 };
      const w = Math.max(rect.width || 0, img.naturalWidth || 0, img.width || 0);
      const h = Math.max(rect.height || 0, img.naturalHeight || 0, img.height || 0);
      if (w > 0 && w <= 64 && h > 0 && h <= 64) {
        return false;
      }
      const matchesFlowHost =
        /\/asb\/|\/fx\/|googleusercontent\.com|storage\.googleapis\.com|flow-content\.google|labs\.google|\.ggpht\.com|^blob:|^data:image\//i.test(
          s
        );
      const isLargeCanvasImage =
        (rect.width >= 96 && rect.height >= 96) ||
        (img.naturalWidth >= 128 && img.naturalHeight >= 128);
      return matchesFlowHost || isLargeCanvasImage;
    });

    const combinedNodes = [...explicitCards, ...standaloneVideos, ...standaloneImages].slice(
      0,
      Math.min(Math.max(1, limit), 100)
    );

    const assignedIds = globalAssignedIds || new Set();
    const seenIds = new Set();
    const items = await mapElementsBatched(combinedNodes, (card, nodeIdx) => {
      const tagLower = card.tagName?.toLowerCase() || '';
      const isDirectVideo = tagLower === 'video';
      const isDirectImg = tagLower === 'img';
      const hasFlowVideoTile =
        tagLower === 'flow-video-tile' || Boolean(card.querySelector?.('flow-video-tile'));
      const hasFlowImageTile =
        tagLower === 'flow-image-tile' ||
        tagLower === 'flow-collection-tile' ||
        (isFlowCustomTileTag(tagLower) && !hasFlowVideoTile) ||
        Boolean(card.querySelector?.('flow-image-tile, flow-collection-tile'));
      const videoEl = isDirectVideo ? card : card.querySelector?.('video');
      const imgEl = isDirectImg ? card : card.querySelector?.('img');
      const mediaType = isDirectVideo || hasFlowVideoTile || Boolean(videoEl) ? 'video' : 'image';
      const videoSrc =
        videoEl?.currentSrc ||
        videoEl?.src ||
        videoEl?.querySelector?.('source[src]')?.getAttribute('src') ||
        '';
      const imgSrc = readDirectImageUrl(card);
      const src = videoSrc || imgSrc;
      const canonicalSrc = normalizeMediaSeedUrl(src);

      const cardText = (card.innerText || card.textContent || '').trim();
      const hasPercentProgress = /\b\d{1,3}\s*%/.test(cardText);
      const isBusy =
        hasPercentProgress ||
        ((hasFlowVideoTile || hasFlowImageTile) && !videoSrc && !imgSrc);

      const nestedMediaId =
        card.querySelector?.('[data-media-id]')?.getAttribute('data-media-id') || '';
      const uuidFromSrc = src.match(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i)?.[0] || '';
      const cardAriaLabel = (card.getAttribute('aria-label') || '').trim();
      const existingStampedId = card.getAttribute('data-flowbeam-asset-id') || '';
      const canReuseStampedId =
        Boolean(existingStampedId) &&
        !assignedIds.has(existingStampedId) &&
        existingStampedId !== 'fbm_video_dbd2657b';

      let rawId =
        card.getAttribute('data-asset-id') ||
        card.getAttribute('data-flow-asset-id') ||
        card.getAttribute('data-media-id') ||
        nestedMediaId ||
        uuidFromSrc ||
        (canReuseStampedId ? existingStampedId : '') ||
        card.getAttribute('data-id') ||
        card.id ||
        '';
      let safeId = rawId.replace(/[^A-Za-z0-9_-]/g, '').slice(0, 80);

      if (!safeId && (canonicalSrc || cardAriaLabel)) {
        const stableSeed = canonicalSrc
          ? canonicalSrc
          : !isGenericGeneratedAriaLabel(cardAriaLabel)
            ? `title:${cardAriaLabel}`
            : `tile:${cardAriaLabel || mediaType}:${nodeIdx}`;
        let salt = 0;
        do {
          safeId = deriveDeterministicAssetId(
            salt === 0 ? stableSeed : `${stableSeed}#${salt}`,
            mediaType,
            salt
          );
          salt += 1;
        } while (assignedIds.has(safeId) && salt < 100);
      }
      if (safeId) {
        assignedIds.add(safeId);
        if (card.getAttribute('data-flowbeam-asset-id') !== safeId) {
          card.setAttribute('data-flowbeam-asset-id', safeId);
        }
      }

      const title = (
        card.getAttribute('data-prompt') ||
        cardAriaLabel ||
        card.querySelector?.('figcaption, [data-testid*="prompt" i]')?.textContent ||
        imgEl?.alt ||
        ''
      )
        .trim()
        .slice(0, 240);

      return {
        assetId: safeId,
        mediaType,
        title,
        isBusy,
        hasMediaSource: !isBusy && Boolean(src || hasFlowVideoTile),
        availableExportTiers:
          mediaType === 'video'
            ? ['270p_gif', '720p_original', '1080p_upscaled', '4k_upscaled_paid']
            : ['1080p_upscaled'],
      };
    });

    return items
      .filter((item) => {
        if (item.isBusy) return false;
        if (!/^[A-Za-z0-9_-]{3,80}$/.test(item.assetId) || seenIds.has(item.assetId)) {
          return false;
        }
        seenIds.add(item.assetId);
        return true;
      })
      .map(({ isBusy: _omitted, ...clean }) => clean);
  }

  async function scrapeAssetCards(limit = 20, { sweepVirtualized = true } = {}) {
    const scrollers = sweepVirtualized ? getFlowGridScrollContainers() : [];
    if (scrollers.length === 0) {
      return scrapeVisibleAssetCardsOnce(limit);
    }

    const mergedById = new Map();
    const globalAssigned = new Set();
    const primary = scrollers[0];
    const maxScroll = Math.max(0, primary.scrollHeight - (primary.clientHeight || 600));
    const step = Math.max(320, Math.floor((primary.clientHeight || 600) * 0.65));

    // Sweep top -> bottom in chronological order, leaving scroll anchored at bottom (where new tiles append)
    const positions = [];
    for (let pos = 0; pos < maxScroll; pos += step) {
      positions.push(pos);
    }
    positions.push(maxScroll);

    for (const pos of positions) {
      primary.scrollTop = pos;
      primary.dispatchEvent(new Event('scroll', { bubbles: true }));
      await sleepMs(90);
      await nextAnimationFrame();
      const batch = await scrapeVisibleAssetCardsOnce(100, globalAssigned);
      for (const item of batch) {
        if (!mergedById.has(item.assetId)) {
          mergedById.set(item.assetId, item);
        }
      }
    }

    const all = Array.from(mergedById.values());
    const cap = Math.min(Math.max(1, limit), 100);
    // Return newest (bottom-most) items up to cap so recent generations are never truncated
    return all.length > cap ? all.slice(all.length - cap) : all;
  }

  async function handleFlowGenerate(intent) {
    const quoteRes = await handleFlowQuote(intent);
    if (!quoteRes.ok) {
      return quoteRes;
    }

    if (!quoteRes.withinBudget) {
      return {
        ok: false,
        code: 'MAX_CREDITS_EXCEEDED',
        error: `Flow quoted ${quoteRes.quotedCredits} credits, exceeding maxCredits=${intent.maxCredits}.`,
        quotedCredits: quoteRes.quotedCredits,
        creditsCharged: 0,
        status: quoteRes.status,
      };
    }

    // Sweep full virtualized grid once so all pre-existing tiles (top to bottom) are recorded in knownIds,
    // leaving the scroll container anchored at the bottom where Google Flow appends newly generated tiles.
    const beforeAssets = await scrapeAssetCards(100, { sweepVirtualized: true });
    const knownIds = new Set(beforeAssets.map((a) => a.assetId));
    const existingErrorCount = document.querySelectorAll('flow-error-tile').length;
    const creditsBefore = quoteRes.status.flowCredits.remaining;
    const promptProbe = String(intent.prompt || '').slice(0, 24).trim();

    await nextAnimationFrame();
    let generateBtn = findGenerateButton();
    for (let retry = 0; !generateBtn && retry < 18; retry += 1) {
      await sleepMs(160);
      generateBtn = findGenerateButton();
    }
    if (!generateBtn) {
      const compRoot = findComposerContainer();
      const compBtns = compRoot
        ? Array.from(compRoot.querySelectorAll('button'))
            .map((b) => {
              const lbl = (b.getAttribute('aria-label') || b.textContent || '').replace(/\s+/g, ' ').trim();
              const dis = b.disabled || b.getAttribute('aria-disabled') === 'true' ? ':dis' : '';
              return `${lbl.slice(0, 24)}${dis}`;
            })
            .join('|')
        : 'no_comp';
      return {
        ok: false,
        code: 'GENERATE_BUTTON_UNAVAILABLE',
        error: `Flow Generate button is disabled or not found (pmSet=${lastPmSetDiag}, compBtns=[${compBtns}]).`,
        creditsCharged: 0,
        status: quoteRes.status,
      };
    }

    const initialBubblesCount = document.querySelectorAll('flow-chat-request-bubble').length;
    const initialGalleriesCount = document.querySelectorAll('flow-chat-media-gallery').length;
    let clickedBtnDiag = (
      generateBtn.getAttribute('aria-label') ||
      generateBtn.textContent ||
      'unnamed_btn'
    )
      .replace(/\s+/g, ' ')
      .trim()
      .slice(0, 28);

    // 1. Primary submit: standard Angular button click (proven across 8 video clips)
    clickAngularControl(generateBtn);

    const stillUnsubmittedInComposer = () => {
      const hasText =
        promptProbe.length >= 6 &&
        Boolean((findComposerInput()?.textContent || '').includes(promptProbe));
      const noNewBubbles =
        document.querySelectorAll('flow-chat-request-bubble').length <= initialBubblesCount &&
        document.querySelectorAll('flow-chat-media-gallery').length <= initialGalleriesCount;
      const noStopBtn = !document.querySelector(
        'button[aria-label*="Stop generation" i], button[aria-label*="Detener" i]'
      );
      return hasText && noNewBubbles && noStopBtn;
    };

    // 2. Progressive retry within 2.5s if prompt is still sitting unsubmitted in ProseMirror
    if (promptProbe.length >= 6) {
      await sleepMs(850);
      await nextAnimationFrame();
      if (stillUnsubmittedInComposer()) {
        const mwSubmit = await callProseMirrorBridge('submit_composer', '');
        if (mwSubmit?.ok) {
          clickedBtnDiag = `mw:${mwSubmit.clickedLabel}@${(mwSubmit.rect || []).join(',')}`;
        }
        await sleepMs(750);
        await nextAnimationFrame();
      }
      if (stillUnsubmittedInComposer()) {
        const retryBtn = findGenerateButton() || generateBtn;
        if (retryBtn) {
          triggerRealClick(retryBtn);
          await sleepMs(500);
        }
      }
      if (stillUnsubmittedInComposer()) {
        await callProseMirrorBridge('confirm_slash', 'submit');
        await sleepMs(400);
      }
    }

    // Poll cleanly for completion, error tile, challenge, or 403 error banner (up to 190s)
    const deadline = Date.now() + 190_000;
    let candidateSettlingId = '';
    let tickCount = 0;
    while (Date.now() < deadline) {
      await sleepMs(2_000);
      tickCount += 1;

      if (detectChallengeInDom()) {
        const pausedStatus = await scrapeFlowStatus();
        return {
          ok: false,
          code: 'CAPTCHA_PAUSED',
          tabState: 'captcha_paused',
          error: 'Anti-bot challenge detected on Flow tab. Automation paused for human verification.',
          status: pausedStatus,
        };
      }

      const err403 = detectHttp403Banner();
      if (err403) {
        const errStatus = await scrapeFlowStatus();
        return {
          ok: false,
          code: 'HTTP_403_STRIKE',
          httpStatus: 403,
          error: `Flow returned a 403/rate-limit error: ${err403}`,
          status: errStatus,
        };
      }

      // Keep virtualized scroll container anchored at bottom (where Flow appends new tiles),
      // and do a full top-to-bottom sweep every 4th tick in case newest items mount at top.
      const scrollers = getFlowGridScrollContainers();
      for (const sc of scrollers) {
        sc.scrollTop = sc.scrollHeight;
        sc.dispatchEvent(new Event('scroll', { bubbles: true }));
      }
      await nextAnimationFrame();

      const errorTiles = document.querySelectorAll('flow-error-tile');
      if (errorTiles.length > existingErrorCount) {
        const topErr = errorTiles[errorTiles.length - 1] || errorTiles[0];
        const reason = (
          topErr?.querySelector?.('.error-message-text')?.textContent ||
          topErr?.textContent ||
          'Flow failed to generate this clip.'
        )
          .replace(/\s+/g, ' ')
          .trim()
          .slice(0, 240);
        const failStatus = await scrapeFlowStatus();
        return {
          ok: false,
          code: 'FLOW_TILE_ERROR',
          error: `Google Flow reported generation failure: ${reason}`,
          creditsCharged: 0,
          status: failStatus,
        };
      }

      const currentAssets = await scrapeAssetCards(100, {
        sweepVirtualized: tickCount % 4 === 0,
      });
      const created = currentAssets.find(
        (a) =>
          !knownIds.has(a.assetId) &&
          a.hasMediaSource &&
          (!intent.mediaType || a.mediaType === intent.mediaType)
      );
      if (created) {
        // Video tiles settle their final aria-label title shortly after 100% completes; confirm across 2 consecutive ticks
        if (created.mediaType === 'video' && candidateSettlingId !== created.assetId) {
          candidateSettlingId = created.assetId;
          continue;
        }
        const afterStatus = await scrapeFlowStatus({ forceRefreshCredits: true });
        const creditsAfter = afterStatus.flowCredits.remaining;
        const measuredDelta =
          creditsBefore !== null && creditsAfter !== null && creditsBefore >= creditsAfter
            ? creditsBefore - creditsAfter
            : quoteRes.quotedCredits;

        return {
          ok: true,
          asset: created,
          quotedCredits: quoteRes.quotedCredits,
          creditsCharged: measuredDelta,
          status: afterStatus,
        };
      }

      if (
        tickCount === 5 &&
        Boolean(document.querySelector('flow-agent-chat-page, flow-base-prompt-box')) &&
        stillUnsubmittedInComposer() &&
        !/\b\d{1,3}\s*%/.test(document.querySelector('flow-chat-feed')?.innerText || '')
      ) {
        const mwDiag = await callProseMirrorBridge('inspect_composer', '');
        const fastFailStatus = await scrapeFlowStatus();
        return {
          ok: false,
          code: 'SUBMIT_NOT_ACCEPTED',
          error: `Flow composer did not accept prompt submission within 10s (pmSet=${lastPmSetDiag}, btn=${clickedBtnDiag}, afterLastBubble=${mwDiag?.afterLastBubbleTag}:${mwDiag?.afterLastBubbleText || 'none'}, snackbars=[${(mwDiag?.snackbars || []).join(' | ')}], feedTail=[${(mwDiag?.feedTailTags || []).join(',')}]).`,
          creditsCharged: 0,
          status: fastFailStatus,
        };
      }
    }

    const timeoutStatus = await scrapeFlowStatus();
    const diagGrid = document.querySelectorAll('flow-grid-tile-container').length;
    const diagImg = document.querySelectorAll('flow-image-tile').length;
    const diagVid = document.querySelectorAll('flow-video-tile').length;
    const diagCol = document.querySelectorAll('flow-collection-tile').length;
    const diagChip = readChipLabelWithoutIcons(document.querySelector('.direct-command-chip')) || 'none';
    const diagPanel = Boolean(document.querySelector('flow-agent-panel'));
    const diagScrollers = getFlowGridScrollContainers().length;
    const diagPromptCleared =
      !promptProbe || !(findComposerInput()?.textContent || '').includes(promptProbe);
    const diagFlowTags = Array.from(
      new Set(
        Array.from((document.querySelector('main, app-root') || document.body).getElementsByTagName('*'))
          .slice(0, 3500)
          .map((el) => el.tagName?.toLowerCase() || '')
          .filter((t) => t.startsWith('flow-') && !t.startsWith('flow-agent-centric') && !t.startsWith('flow-nav-'))
      )
    )
      .slice(0, 14)
      .join(',');
    return {
      ok: false,
      code: 'GENERATION_TIMEOUT',
      error: `Timed out waiting for Flow media card to finish rendering (grid=${diagGrid}, imgTile=${diagImg}, vidTile=${diagVid}, colTile=${diagCol}, scrollers=${diagScrollers}, pmSet=${lastPmSetDiag}, btn=${clickedBtnDiag}, promptCleared=${diagPromptCleared}, chip=${diagChip}, agentPanel=${diagPanel}, flowTags=[${diagFlowTags}]).`,
      status: timeoutStatus,
    };
  }

  function arrayBufferToBase64(buffer) {
    const bytes = new Uint8Array(buffer);
    const chunkSize = 0x8000;
    const parts = [];
    for (let i = 0; i < bytes.length; i += chunkSize) {
      parts.push(String.fromCharCode(...bytes.subarray(i, i + chunkSize)));
    }
    return btoa(parts.join(''));
  }

  function readDirectVideoUrl(root) {
    if (!root) return '';
    const v = root.matches?.('video') ? root : root.querySelector?.('video');
    if (!v) return '';
    return (
      v.currentSrc ||
      v.src ||
      v.querySelector?.('source[src]')?.getAttribute('src') ||
      ''
    );
  }

  async function resolveVideoStreamUrlFromCard(targetCard) {
    let url = readDirectVideoUrl(targetCard);
    if (url) return url;

    // 1. Hover tile to trigger Flow's lazy <video> preview player mount
    if (typeof targetCard.scrollIntoView === 'function') {
      try {
        targetCard.scrollIntoView({ block: 'center', inline: 'nearest' });
      } catch {
        targetCard.scrollIntoView();
      }
    }
    const hoverTarget = targetCard.querySelector?.('flow-video-tile') || targetCard;
    const rect = typeof hoverTarget.getBoundingClientRect === 'function'
      ? hoverTarget.getBoundingClientRect()
      : { left: 200, top: 200, width: 200, height: 300 };
    const evOpts = {
      bubbles: true,
      cancelable: true,
      composed: true,
      clientX: rect.left + rect.width / 2,
      clientY: rect.top + rect.height / 2,
    };
    if (typeof PointerEvent === 'function') {
      hoverTarget.dispatchEvent(new PointerEvent('pointerenter', { ...evOpts, pointerId: 1, isPrimary: true }));
      hoverTarget.dispatchEvent(new PointerEvent('pointerover', { ...evOpts, pointerId: 1, isPrimary: true }));
      hoverTarget.dispatchEvent(new PointerEvent('pointermove', { ...evOpts, pointerId: 1, isPrimary: true }));
    }
    if (typeof MouseEvent === 'function') {
      hoverTarget.dispatchEvent(new MouseEvent('mouseenter', evOpts));
      hoverTarget.dispatchEvent(new MouseEvent('mouseover', evOpts));
      hoverTarget.dispatchEvent(new MouseEvent('mousemove', evOpts));
    }

    for (let t = 0; t < 8; t += 1) {
      await sleepMs(250);
      url = readDirectVideoUrl(targetCard);
      if (url) return url;
    }

    // 2. Background-tab fallback: open Flow's detail player view to mount <video src>, capture URL, then close
    const preExistingVideoUrls = new Set(
      Array.from(document.querySelectorAll('video'))
        .map((v) => readDirectVideoUrl(v))
        .filter(Boolean)
    );

    const openTarget =
      targetCard.querySelector?.('flow-video-tile img, flow-video-tile, a, img') || targetCard;
    clickAngularControl(openTarget);

    let capturedUrl = '';
    for (let t = 0; t < 40 && !capturedUrl; t += 1) {
      await sleepMs(250);
      capturedUrl = readDirectVideoUrl(targetCard);
      if (capturedUrl) break;
      const allVideos = Array.from(document.querySelectorAll('video'));
      const newVideo = allVideos.find((v) => {
        const u = readDirectVideoUrl(v);
        if (!u) return false;
        if (!preExistingVideoUrls.has(u)) return true;
        return Boolean(targetCard.contains?.(v) || v.closest?.('.cdk-overlay-container'));
      });
      if (newVideo) {
        capturedUrl = readDirectVideoUrl(newVideo);
      }
    }

    // Return cleanly to project grid if detail view opened
    const backBtn = document.querySelector(
      'button[aria-label="Back button to go to previous page" i], .cdk-overlay-pane button[aria-label="Close" i]'
    );
    if (backBtn) {
      clickAngularControl(backBtn);
      await sleepMs(250);
    } else {
      (document.activeElement || document.body).dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Escape', code: 'Escape', bubbles: true, cancelable: true })
      );
      await sleepMs(200);
    }

    return capturedUrl;
  }

  function findMountedCardByAssetId(assetId) {
    const composerRoot = findComposerContainer();
    const allCards = [
      ...findFlowCanvasTileElements(composerRoot),
      ...Array.from(
        document.querySelectorAll(
          '[data-asset-id], [data-flow-asset-id], [data-media-id], [data-flowbeam-asset-id], article[data-id], [data-testid*="asset-card" i], main figure, main video, video, main img, img'
        )
      ),
    ];
    for (const card of allCards) {
      if (isElementInsideComposerOrOverlay(card, composerRoot)) {
        continue;
      }
      const nestedMediaId =
        card.querySelector?.('[data-media-id]')?.getAttribute('data-media-id') || '';
      const candidates = [
        card.getAttribute('data-asset-id'),
        card.getAttribute('data-flow-asset-id'),
        card.getAttribute('data-media-id'),
        nestedMediaId,
        card.getAttribute('data-flowbeam-asset-id'),
        card.getAttribute('data-id'),
        card.id,
      ]
        .filter(Boolean)
        .map((v) => String(v).replace(/[^A-Za-z0-9_-]/g, ''));
      if (candidates.includes(assetId)) {
        return card;
      }
    }
    return null;
  }

  async function handleFlowDownloadAsset(intent) {
    const exportTier = intent.exportTier || '1080p_upscaled';
    if (exportTier === '4k_upscaled_paid' && intent.allowPaid4k !== true) {
      return {
        ok: false,
        code: 'PAID_4K_BLOCKED',
        error: '4K Upscaled costs 50 Flow credits and is blocked unless allowPaid4k: true is confirmed.',
      };
    }

    const status = await scrapeFlowStatus();
    if (status.tabState !== 'connected') {
      return {
        ok: false,
        code: status.tabState.toUpperCase(),
        error: `Cannot export asset while Flow tab is ${status.tabState}.`,
        status,
      };
    }

    // Search current viewport first, then sweep virtualized scroll container (bottom -> top) until target tile mounts
    await scrapeVisibleAssetCardsOnce(100);
    await nextAnimationFrame();
    let targetCard = findMountedCardByAssetId(intent.assetId);

    if (!targetCard) {
      const scrollers = getFlowGridScrollContainers();
      const globalAssigned = new Set();
      for (const sc of scrollers) {
        const maxScroll = Math.max(0, sc.scrollHeight - (sc.clientHeight || 600));
        const step = Math.max(320, Math.floor((sc.clientHeight || 600) * 0.65));
        for (let pos = maxScroll; pos >= 0; pos -= step) {
          sc.scrollTop = pos;
          sc.dispatchEvent(new Event('scroll', { bubbles: true }));
          await sleepMs(100);
          await nextAnimationFrame();
          await scrapeVisibleAssetCardsOnce(100, globalAssigned);
          targetCard = findMountedCardByAssetId(intent.assetId);
          if (targetCard) break;
          if (pos === 0) break;
        }
        if (!targetCard && maxScroll > 0) {
          sc.scrollTop = 0;
          sc.dispatchEvent(new Event('scroll', { bubbles: true }));
          await sleepMs(100);
          await nextAnimationFrame();
          await scrapeVisibleAssetCardsOnce(100, globalAssigned);
          targetCard = findMountedCardByAssetId(intent.assetId);
        }
        if (targetCard) break;
      }
    }

    if (!targetCard) {
      return {
        ok: false,
        code: 'ASSET_NOT_FOUND',
        error: `Asset "${intent.assetId}" is not loaded in the current Flow project view.`,
        status,
      };
    }

    const isVideoAsset =
      targetCard.tagName?.toLowerCase() === 'video' ||
      targetCard.tagName?.toLowerCase() === 'flow-video-tile' ||
      Boolean(targetCard.querySelector?.('flow-video-tile, video'));

    // Check tier export link / menu option matching requested exportTier
    const tierKeywords = EXPORT_TIER_LABELS[exportTier] || ['1080p'];
    let downloadUrl = targetCard.getAttribute(`data-export-url-${exportTier}`) || '';

    if (!downloadUrl && typeof targetCard.querySelectorAll === 'function') {
      const tierOption = Array.from(targetCard.querySelectorAll('a[href], button[data-download-url]')).find(
        (el) => {
          const txt = (el.textContent || el.getAttribute('aria-label') || '').toLowerCase();
          if (exportTier !== '4k_upscaled_paid' && (txt.includes('4k') || txt.includes('50 credits'))) {
            return false;
          }
          return tierKeywords.some((kw) => txt.includes(kw));
        }
      );
      if (tierOption) {
        downloadUrl =
          tierOption.getAttribute('data-download-url') ||
          (tierOption instanceof HTMLAnchorElement ? tierOption.href : '');
      }
    }

    if (!downloadUrl) {
      if (isVideoAsset) {
        downloadUrl = await resolveVideoStreamUrlFromCard(targetCard);
      } else {
        downloadUrl = readDirectImageUrl(targetCard);
      }
    }

    if (!downloadUrl) {
      return {
        ok: false,
        code: 'MEDIA_STREAM_UNAVAILABLE',
        error: `Could not resolve media stream URL for asset "${intent.assetId}" (${exportTier}).`,
        status,
      };
    }

    let parsedUrl;
    try {
      parsedUrl = new URL(downloadUrl, globalThis.location.origin);
    } catch {
      return {
        ok: false,
        code: 'UNSAFE_MEDIA_ORIGIN',
        error: 'Refusing malformed media URL.',
        status,
      };
    }
    if (!isAllowedFlowMediaUrl(parsedUrl)) {
      return {
        ok: false,
        code: 'UNSAFE_MEDIA_ORIGIN',
        error: 'Refusing media URL outside allowlisted Google Flow origins.',
        status,
      };
    }

    if (parsedUrl.protocol === 'data:') {
      const dataMatch = /^data:(image\/(?:png|jpeg|jpg|webp));base64,([A-Za-z0-9+/=\s]+)$/i.exec(
        parsedUrl.href
      );
      if (!dataMatch) {
        return {
          ok: false,
          code: 'UNSAFE_MEDIA_ORIGIN',
          error: 'Refusing unsupported data URI media payload.',
          status,
        };
      }
      const mimeType = dataMatch[1].toLowerCase() === 'image/jpg' ? 'image/jpeg' : dataMatch[1].toLowerCase();
      const cleanB64 = dataMatch[2].replace(/\s+/g, '');
      const binStr = atob(cleanB64);
      if (binStr.length > MAX_EXPORT_BYTES) {
        return {
          ok: false,
          code: 'ASSET_TOO_LARGE',
          error: `Asset exceeds maximum export size of ${MAX_EXPORT_BYTES} bytes.`,
          status,
        };
      }
      const bytes = new Uint8Array(binStr.length);
      for (let i = 0; i < binStr.length; i += 1) {
        bytes[i] = binStr.charCodeAt(i);
      }
      const digestBuf = await globalThis.crypto.subtle.digest('SHA-256', bytes.buffer);
      const sha256 = Array.from(new Uint8Array(digestBuf), (b) => b.toString(16).padStart(2, '0')).join('');
      return {
        ok: true,
        assetId: intent.assetId,
        exportTier,
        creditsCharged: 0,
        contentType: mimeType,
        byteLength: bytes.byteLength,
        sha256,
        base64Data: cleanB64,
        status: await scrapeFlowStatus(),
      };
    }

    let resp;
    try {
      const credMode =
        parsedUrl.protocol === 'blob:' || parsedUrl.origin === globalThis.location.origin
          ? 'same-origin'
          : 'omit';
      resp = await fetch(parsedUrl.href, { credentials: credMode });
    } catch (fetchErr) {
      if (parsedUrl.protocol === 'https:') {
        return {
          ok: true,
          deferredMediaUrl: parsedUrl.href,
          assetId: intent.assetId,
          exportTier,
          creditsCharged: exportTier === '4k_upscaled_paid' ? 50 : 0,
          status: await scrapeFlowStatus(),
        };
      }
      return {
        ok: false,
        code: 'ASSET_FETCH_FAILED',
        error: fetchErr instanceof Error ? fetchErr.message : 'Asset fetch failed.',
        status,
      };
    }
    if (resp.url) {
      let finalUrl;
      try {
        finalUrl = new URL(resp.url, globalThis.location.origin);
      } catch {
        await resp.body?.cancel?.().catch(() => {});
        return {
          ok: false,
          code: 'UNSAFE_MEDIA_ORIGIN',
          error: 'Refusing malformed post-redirect media URL.',
          status,
        };
      }
      if (!isAllowedFlowMediaUrl(finalUrl)) {
        await resp.body?.cancel?.().catch(() => {});
        return {
          ok: false,
          code: 'UNSAFE_MEDIA_ORIGIN',
          error: 'Refusing post-redirect media URL outside allowlisted Google Flow origins.',
          status,
        };
      }
    }
    if (resp.status === 403) {
      return {
        ok: false,
        code: 'HTTP_403_STRIKE',
        httpStatus: 403,
        error: 'Flow returned HTTP 403 while fetching asset export.',
        status,
      };
    }
    if (!resp.ok) {
      return {
        ok: false,
        code: 'ASSET_FETCH_FAILED',
        error: `Asset stream returned HTTP ${resp.status}.`,
        status,
      };
    }

    const contentLengthHeader = resp.headers.get('content-length');
    if (contentLengthHeader !== null && contentLengthHeader.trim() !== '') {
      const declaredBytes = Number(contentLengthHeader);
      if (Number.isFinite(declaredBytes) && declaredBytes > MAX_EXPORT_BYTES) {
        await resp.body?.cancel?.().catch(() => {});
        return {
          ok: false,
          code: 'ASSET_TOO_LARGE',
          error: `Asset exceeds maximum export size of ${MAX_EXPORT_BYTES} bytes.`,
          status,
        };
      }
    }

    const contentType = resp.headers.get('content-type') || 'application/octet-stream';
    const buf = await resp.arrayBuffer();
    if (buf.byteLength > MAX_EXPORT_BYTES) {
      return {
        ok: false,
        code: 'ASSET_TOO_LARGE',
        error: `Asset exceeds maximum export size of ${MAX_EXPORT_BYTES} bytes.`,
        status,
      };
    }
    const digestBuf = await globalThis.crypto.subtle.digest('SHA-256', buf);
    const sha256 = Array.from(new Uint8Array(digestBuf), (b) => b.toString(16).padStart(2, '0')).join('');

    return {
      ok: true,
      assetId: intent.assetId,
      exportTier,
      creditsCharged: exportTier === '4k_upscaled_paid' ? 50 : 0,
      contentType,
      byteLength: buf.byteLength,
      sha256,
      base64Data: arrayBufferToBase64(buf),
      status: await scrapeFlowStatus(),
    };
  }

  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (
      !chrome.runtime?.id ||
      globalThis.__FLOWBEAM_CONTENT_BUILD__ !== CONTENT_BUILD ||
      !message ||
      message.target !== 'FLOWBEAM_CONTENT'
    ) {
      return false;
    }

    if (!(sender && sender.id === chrome.runtime.id && !sender.tab)) {
      sendResponse({
        ok: false,
        code: 'FORBIDDEN_SENDER',
        error: 'Untrusted message sender context.',
      });
      return false;
    }

    (async () => {
      const reply = (payload) => sendResponse({ contentBuild: CONTENT_BUILD, ...payload });
      try {
        const intent = message.intent || {};
        switch (intent.action) {
          case 'flow_status': {
            const status = await scrapeFlowStatus();
            reply({ ok: true, creditsCharged: 0, status });
            return;
          }
          case 'flow_quote': {
            const res = await handleFlowQuote(intent);
            reply(res);
            return;
          }
          case 'flow_generate': {
            const res = await handleFlowGenerate(intent);
            reply(res);
            return;
          }
          case 'flow_list_assets': {
            const status = await scrapeFlowStatus();
            const assets = status.tabState === 'connected' ? await scrapeAssetCards(intent.limit ?? 20) : [];
            reply({ ok: true, creditsCharged: 0, assets, count: assets.length, status });
            return;
          }
          case 'flow_download_asset': {
            const res = await handleFlowDownloadAsset(intent);
            reply(res);
            return;
          }
          default:
            reply({ ok: false, error: `Unsupported content intent "${intent.action}".` });
        }
      } catch (err) {
        reply({
          ok: false,
          error: err instanceof Error ? err.message : 'Unexpected content script error.',
        });
      }
    })();

    return true;
  });

  // Push an initial passive read-only status snapshot once loaded
  (async () => {
    try {
      const initialStatus = await scrapeFlowStatus();
      await chrome.runtime.sendMessage({
        type: 'FLOW_CONTENT_TELEMETRY',
        status: initialStatus,
      });
    } catch {
      // Service worker may still be waking; next alarm poll will collect snapshot.
    }
  })();
})();
