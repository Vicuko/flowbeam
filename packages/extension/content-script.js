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
  if (globalThis.__FLOWBEAM_CONTENT_SCRIPT_LOADED__) {
    return;
  }
  globalThis.__FLOWBEAM_CONTENT_SCRIPT_LOADED__ = true;

  const BATCH_SIZE = 20;
  const MAX_EXPORT_BYTES = 50 * 1024 * 1024;

  const EXPORT_TIER_LABELS = Object.freeze({
    '270p_gif': ['270p', 'animated gif', 'gif'],
    '720p_original': ['720p', 'original'],
    '1080p_upscaled': ['1080p', '1080p upscaled'],
    '4k_upscaled_paid': ['4k', '4k upscaled'],
  });

  function isAllowedFlowMediaUrl(parsedUrl, pageOrigin = globalThis.location.origin) {
    if (!(parsedUrl instanceof URL)) {
      return false;
    }
    if (parsedUrl.protocol === 'blob:') {
      return parsedUrl.href.startsWith(`blob:${pageOrigin}/`);
    }
    if (parsedUrl.protocol === 'https:') {
      const host = parsedUrl.hostname.toLowerCase();
      return (
        host === 'flow.google.com' ||
        host.endsWith('.googleusercontent.com') ||
        host.endsWith('.googleapis.com') ||
        host.endsWith('.ggpht.com') ||
        host.endsWith('.gstatic.com')
      );
    }
    return false;
  }

  function nextAnimationFrame() {
    return new Promise((resolve) => {
      globalThis.requestAnimationFrame(() => resolve());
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
      for (const el of slice) {
        results.push(mapper(el));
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

  function detectChallengeInDom() {
    const challengeSelectors = [
      'iframe[src*="recaptcha" i]',
      'iframe[title*="recaptcha" i]',
      'iframe[src*="hcaptcha" i]',
      'iframe[src*="turnstile" i]',
      '[data-flow-captcha="true"]',
      '#captcha-form',
    ];
    for (const sel of challengeSelectors) {
      const node = document.querySelector(sel);
      if (node) return true;
    }
    const alertNodes = document.querySelectorAll('[role="alert"], [role="dialog"]');
    for (const node of alertNodes) {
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
        'textarea, [contenteditable="true"], [data-flow-composer], [data-testid*="prompt" i], main [role="textbox"]'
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
    const alerts = document.querySelectorAll('[role="alert"], [data-flow-error], .error-toast, .snackbar');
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
      '[data-flow-account-alias], [aria-label*="Google Account" i], header [aria-label*="@" i], [data-account-label]'
    );
    if (profileNode) {
      const raw =
        profileNode.getAttribute('data-flow-account-alias') ||
        profileNode.getAttribute('data-account-label') ||
        profileNode.getAttribute('aria-label') ||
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
      const headerText = (document.querySelector('header, nav, [data-flow-header]')?.textContent || '').toUpperCase();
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
      '[aria-label*="credit" i], [data-testid*="credit" i], header span, header div, nav span'
    );
    for (const el of candidates) {
      const txt = (el.getAttribute('aria-label') || el.textContent || '').trim();
      if (!/credits?\b/i.test(txt) || /generating will use/i.test(txt)) continue;

      const ratioMatch = txt.replace(/,/g, '').match(/(\d{1,7})\s*(?:\/|of)\s*(\d{1,7})\s*credits?/i);
      if (ratioMatch) {
        return {
          remaining: Number.parseInt(ratioMatch[1], 10),
          monthlyAllowance: Number.parseInt(ratioMatch[2], 10),
        };
      }

      const singleMatch = txt.replace(/,/g, '').match(/(\d{1,7})\s*(?:flow\s+)?credits?\s*(?:left|remaining|available)?/i);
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
    const modelsLive = {};
    const optionNodes = document.querySelectorAll(
      '[data-flow-model], [role="option"], [role="menuitemradio"], [data-testid*="model-option" i]'
    );

    for (const node of optionNodes) {
      const rawText = (node.getAttribute('data-flow-model') || node.textContent || '').trim();
      if (!rawText) continue;
      if (/deprecated/i.test(rawText) || node.getAttribute('aria-disabled') === 'true') {
        continue;
      }

      const costAttr = node.getAttribute('data-credit-cost');
      if (costAttr !== null) {
        const cleanName = rawText.replace(/\s+/g, ' ').slice(0, 64);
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

  async function scrapeFlowStatus() {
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

    const { accountAlias, planTier } = extractAccountAndTier();
    const flowCredits = extractFlowCredits();
    const modelsLive = extractLiveModels();

    return {
      tabState: 'connected',
      accountAlias,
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
      ).toLowerCase();

      if (label.includes('flow agent')) {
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

  function findComposerInput() {
    return document.querySelector(
      'textarea[data-flow-prompt], textarea[placeholder*="prompt" i], textarea[placeholder*="describe" i], textarea, [contenteditable="true"][role="textbox"], main [contenteditable="true"]'
    );
  }

  async function populateComposerFields(intent) {
    await ensureManualComposerMode();
    await nextAnimationFrame();

    // Select media type tab/pill (Image vs Video) if present
    const modeButtons = document.querySelectorAll('button, [role="tab"], [role="radio"]');
    for (const btn of modeButtons) {
      const txt = (btn.textContent || btn.getAttribute('aria-label') || '').trim().toLowerCase();
      if (intent.mediaType === 'image' && (txt === 'image' || txt === 'images')) {
        if (btn.getAttribute('aria-selected') !== 'true' && btn.getAttribute('aria-pressed') !== 'true') {
          btn.click();
        }
        break;
      }
      if (intent.mediaType === 'video' && (txt === 'video' || txt === 'videos')) {
        if (btn.getAttribute('aria-selected') !== 'true' && btn.getAttribute('aria-pressed') !== 'true') {
          btn.click();
        }
        break;
      }
    }

    // Select model option if matching selector exists
    if (intent.model) {
      const modelOption = Array.from(
        document.querySelectorAll('[data-flow-model], [role="option"], [role="menuitemradio"], button')
      ).find((el) => {
        const name = (el.getAttribute('data-flow-model') || el.textContent || '').trim().toLowerCase();
        return name === intent.model.toLowerCase() && !name.includes('deprecated');
      });
      if (modelOption) {
        modelOption.click();
      }
    }

    // Select aspect ratio if specified
    if (intent.aspectRatio) {
      const ratioBtn = Array.from(document.querySelectorAll('button, [role="radio"], [role="option"]')).find(
        (el) => (el.textContent || el.getAttribute('aria-label') || '').includes(intent.aspectRatio)
      );
      if (ratioBtn) {
        ratioBtn.click();
      }
    }

    await nextAnimationFrame();
    const input = findComposerInput();
    if (!input) {
      return { ok: false, error: 'Flow prompt composer is not visible on the active tab.' };
    }

    if (input instanceof HTMLTextAreaElement || input instanceof HTMLInputElement) {
      const proto = input instanceof HTMLTextAreaElement
        ? HTMLTextAreaElement.prototype
        : HTMLInputElement.prototype;
      const nativeSetter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
      if (nativeSetter) {
        nativeSetter.call(input, intent.prompt);
      } else {
        input.value = intent.prompt;
      }
      input.dispatchEvent(new InputEvent('input', { bubbles: true, data: intent.prompt }));
      input.dispatchEvent(new Event('change', { bubbles: true }));
    } else {
      input.focus();
      input.textContent = intent.prompt;
      input.dispatchEvent(new InputEvent('input', { bubbles: true, data: intent.prompt }));
    }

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

    const candidates = document.querySelectorAll(
      '[data-testid*="quote" i], [aria-live], form span, form div, footer span, button[type="submit"], main button'
    );
    for (const node of candidates) {
      const txt = (node.textContent || node.getAttribute('aria-label') || '').replace(/,/g, '').trim();
      const willUseMatch = txt.match(/generating\s+will\s+use\s+(\d{1,5})\s+credits?/i);
      if (willUseMatch) {
        return { quotedCredits: Number.parseInt(willUseMatch[1], 10), source: 'dom_generating_will_use' };
      }
      const btnCostMatch = txt.match(/\bgenerate\b[^0-9]{0,20}(\d{1,5})\s*credits?/i);
      if (btnCostMatch) {
        return { quotedCredits: Number.parseInt(btnCostMatch[1], 10), source: 'dom_generate_button' };
      }
      if (/\bfree\b|\b0\s*credits?\b/i.test(txt) && /generate|will use/i.test(txt)) {
        return { quotedCredits: 0, source: 'dom_zero_credit_badge' };
      }
    }

    if (intent.model && Object.hasOwn(liveModels, intent.model)) {
      return { quotedCredits: liveModels[intent.model], source: 'live_model_table' };
    }

    return { quotedCredits: null, source: 'unavailable' };
  }

  async function handleFlowQuote(intent) {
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
      return { ok: false, code: 'COMPOSER_NOT_FOUND', error: populated.error, status };
    }

    const quote = readComposerCreditQuote(intent, status.modelsLive);
    if (quote.quotedCredits === null) {
      return {
        ok: false,
        code: 'QUOTE_UNREADABLE',
        error: 'Could not verify credit cost from Flow composer DOM; refusing blind spend.',
        status,
      };
    }

    return {
      ok: true,
      quotedCredits: quote.quotedCredits,
      quoteSource: quote.source,
      maxCredits: intent.maxCredits,
      withinBudget: quote.quotedCredits <= intent.maxCredits,
      manualModeConfirmed: true,
      model: intent.model,
      mediaType: intent.mediaType,
      status,
    };
  }

  function findGenerateButton() {
    const explicit = document.querySelector('button[data-flow-generate], button[data-testid*="generate" i]');
    if (explicit && !explicit.disabled) return explicit;

    const buttons = document.querySelectorAll('main button, form button');
    for (const btn of buttons) {
      if (btn.disabled) continue;
      const label = (btn.textContent || btn.getAttribute('aria-label') || '').trim().toLowerCase();
      if (label === 'generate' || label.startsWith('generate ') || label.includes('create video')) {
        return btn;
      }
    }
    return null;
  }

  async function scrapeAssetCards(limit = 20) {
    const cardNodes = document.querySelectorAll(
      '[data-asset-id], [data-flow-asset-id], article[data-id], [data-testid*="asset-card" i], main figure'
    );
    const sliced = Array.from(cardNodes).slice(0, Math.min(Math.max(1, limit), 100));

    const items = await mapElementsBatched(sliced, (card) => {
      const rawId =
        card.getAttribute('data-asset-id') ||
        card.getAttribute('data-flow-asset-id') ||
        card.getAttribute('data-id') ||
        card.id ||
        '';
      const safeId = rawId.replace(/[^A-Za-z0-9_-]/g, '').slice(0, 80);
      const videoEl = card.querySelector('video');
      const imgEl = card.querySelector('img');
      const mediaType = videoEl ? 'video' : 'image';
      const src = videoEl?.currentSrc || videoEl?.src || imgEl?.currentSrc || imgEl?.src || '';
      const title = (
        card.getAttribute('data-prompt') ||
        card.querySelector('figcaption, [data-testid*="prompt" i]')?.textContent ||
        imgEl?.alt ||
        ''
      )
        .trim()
        .slice(0, 240);

      return {
        assetId: safeId,
        mediaType,
        title,
        hasMediaSource: Boolean(src),
        availableExportTiers:
          mediaType === 'video'
            ? ['270p_gif', '720p_original', '1080p_upscaled', '4k_upscaled_paid']
            : ['1080p_upscaled'],
      };
    });

    return items.filter((item) => /^[A-Za-z0-9_-]{3,80}$/.test(item.assetId));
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

    const beforeAssets = await scrapeAssetCards(50);
    const knownIds = new Set(beforeAssets.map((a) => a.assetId));
    const creditsBefore = quoteRes.status.flowCredits.remaining;

    await nextAnimationFrame();
    const generateBtn = findGenerateButton();
    if (!generateBtn) {
      return {
        ok: false,
        code: 'GENERATE_BUTTON_UNAVAILABLE',
        error: 'Flow Generate button is disabled or not found.',
        creditsCharged: 0,
        status: quoteRes.status,
      };
    }

    generateBtn.click();

    // Poll cleanly for completion, challenge, or 403 error banner (up to 180s)
    const deadline = Date.now() + 180_000;
    while (Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 1_500));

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

      const currentAssets = await scrapeAssetCards(20);
      const created = currentAssets.find((a) => !knownIds.has(a.assetId) && a.hasMediaSource);
      if (created) {
        const afterStatus = await scrapeFlowStatus();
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
    }

    const timeoutStatus = await scrapeFlowStatus();
    return {
      ok: false,
      code: 'GENERATION_TIMEOUT',
      error: 'Timed out waiting for Flow media card to finish rendering.',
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

    await nextAnimationFrame();
    const allCards = document.querySelectorAll(
      '[data-asset-id], [data-flow-asset-id], article[data-id], [data-testid*="asset-card" i], main figure'
    );
    let targetCard = null;
    for (const card of allCards) {
      const rawId = (
        card.getAttribute('data-asset-id') ||
        card.getAttribute('data-flow-asset-id') ||
        card.getAttribute('data-id') ||
        card.id ||
        ''
      ).replace(/[^A-Za-z0-9_-]/g, '');
      if (rawId === intent.assetId) {
        targetCard = card;
        break;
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

    // Check tier export link / menu option matching requested exportTier
    const tierKeywords = EXPORT_TIER_LABELS[exportTier] || ['1080p'];
    let downloadUrl = targetCard.getAttribute(`data-export-url-${exportTier}`) || '';

    if (!downloadUrl) {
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
      const mediaNode = targetCard.querySelector('video, img');
      downloadUrl = mediaNode?.currentSrc || mediaNode?.src || '';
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

    const resp = await fetch(parsedUrl.href, { credentials: 'same-origin' });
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
    if (!message || message.target !== 'FLOWBEAM_CONTENT') {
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
      try {
        const intent = message.intent || {};
        switch (intent.action) {
          case 'flow_status': {
            const status = await scrapeFlowStatus();
            sendResponse({ ok: true, creditsCharged: 0, status });
            return;
          }
          case 'flow_quote': {
            const res = await handleFlowQuote(intent);
            sendResponse(res);
            return;
          }
          case 'flow_generate': {
            const res = await handleFlowGenerate(intent);
            sendResponse(res);
            return;
          }
          case 'flow_list_assets': {
            const status = await scrapeFlowStatus();
            const assets = status.tabState === 'connected' ? await scrapeAssetCards(intent.limit ?? 20) : [];
            sendResponse({ ok: true, creditsCharged: 0, assets, count: assets.length, status });
            return;
          }
          case 'flow_download_asset': {
            const res = await handleFlowDownloadAsset(intent);
            sendResponse(res);
            return;
          }
          default:
            sendResponse({ ok: false, error: `Unsupported content intent "${intent.action}".` });
        }
      } catch (err) {
        sendResponse({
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
