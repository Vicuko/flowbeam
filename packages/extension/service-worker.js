/**
 * FlowBeam Manifest V3 Background Service Worker.
 *
 * Responsibilities:
 *  - Registers all Chrome lifecycle, alarm, tab, and message listeners synchronously at top level.
 *  - Persists all configuration, UTC daily credit ledger, 10-minute rolling burst window,
 *    consecutive 403 strike count, and Checkpoint approval queue in `chrome.storage` (never
 *    relying on ephemeral in-memory variables across SW suspension).
 *  - Maintains an outbound-only `wss://` tunnel to the user's self-hosted Cloudflare Relay (`/v1/ws`).
 *  - Enforces 15-35s CSPRNG human jitter, daily credit caps, 5-jobs/10m burst ceiling,
 *    Checkpoint human approval mode, and an immediate 2-strike 403 / challenge circuit breaker.
 *  - Uploads exported media blobs directly via binary `PUT /v1/assets/:assetId`.
 */

import {
  DEFAULT_JITTER_RANGE_MS,
  DEFAULT_SESSION_TTL_SEC,
  MAX_BURST_10M,
  MAX_CONSECUTIVE_403_STRIKES,
  MAX_SESSION_TTL_SEC,
  computeHumanJitterMs,
  sanitizeAccountTelemetry,
  validateAgentIntent,
} from './protocol.js';

const SW_BUILD = '0.1.21';
const HEARTBEAT_ALARM = 'flowbeam-heartbeat';
const BURST_WINDOW_MS = 10 * 60 * 1_000;
const CHECKPOINT_TIMEOUT_MS = 120_000;
const FLOW_ORIGIN_PATTERN = 'https://flow.google.com/*';
const POPUP_MESSAGE_TYPES = new Set([
  'GET_POPUP_STATE',
  'SAVE_POPUP_CONFIG',
  'SET_AUTONOMY_MODE',
  'MINT_SESSION_TOKEN',
  'REVOKE_SINGLE_SESSION',
  'REVOKE_SESSION_TOKENS',
  'RESOLVE_CHECKPOINT',
  'RESET_CIRCUIT_BREAKER',
  'PIN_ACTIVE_FLOW_TAB',
]);

const DEFAULT_CONFIG = Object.freeze({
  relayUrl: '',
  adminSecret: '',
  accountAliasOverride: '',
  autonomyMode: 'checkpoint', // 'checkpoint' | 'auto'
  dailyCreditLimit: 500,
  defaultSessionMaxCredits: 150,
  defaultSessionTtlSec: DEFAULT_SESSION_TTL_SEC,
});

/**
 * Verifies intra-extension message sender privilege boundaries so compromised or
 * untrusted contexts cannot invoke privileged popup or telemetry handlers.
 */
export function isTrustedExtensionSender(sender, expectedRole) {
  if (!sender || typeof sender !== 'object') {
    return false;
  }
  if (
    typeof chrome === 'undefined' ||
    !chrome.runtime ||
    typeof chrome.runtime.id !== 'string' ||
    !chrome.runtime.id
  ) {
    return false;
  }
  if (sender.id !== chrome.runtime.id) {
    return false;
  }

  if (expectedRole === 'popup') {
    if (sender.tab) {
      return false;
    }
    const popupPrefix = chrome.runtime.getURL('popup/');
    if (typeof sender.url !== 'string' || !sender.url.startsWith(popupPrefix)) {
      return false;
    }
    try {
      return new URL(sender.url).href.startsWith(popupPrefix);
    } catch {
      return false;
    }
  }

  if (expectedRole === 'flow_content') {
    if (
      typeof sender.tab?.url !== 'string' ||
      !sender.tab.url.startsWith('https://flow.google.com/')
    ) {
      return false;
    }
    try {
      return new URL(sender.tab.url).origin === 'https://flow.google.com';
    } catch {
      return false;
    }
  }

  return false;
}

/**
 * Mints a replay-guarded HMAC-SHA256 WebSocket subprotocol ticket
 * (`flowbeam-hmac.<ts>.<nonceHex>.<sigHex>`), replacing legacy raw
 * `flowbeam-secret.` subprotocol authentication without exposing the secret on the wire.
 */
export async function mintWsHmacSubprotocol(adminSecret, nowMs = Date.now()) {
  const secret = typeof adminSecret === 'string' ? adminSecret : '';
  if (!secret) {
    throw new Error('Admin pairing secret is required to mint WebSocket ticket.');
  }
  const ts = Math.trunc(Number(nowMs));
  if (!Number.isFinite(ts) || ts < 0) {
    throw new Error('Valid timestamp is required to mint WebSocket ticket.');
  }

  const nonceBytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(nonceBytes);
  const nonceHex = Array.from(nonceBytes, (b) => b.toString(16).padStart(2, '0')).join('');

  const encoder = new TextEncoder();
  const key = await globalThis.crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const message = `flowbeam-ws-v1:${ts}:${nonceHex}`;
  const sigBuf = await globalThis.crypto.subtle.sign('HMAC', key, encoder.encode(message));
  const sigHex = Array.from(new Uint8Array(sigBuf), (b) => b.toString(16).padStart(2, '0')).join('');
  return `flowbeam-hmac.${ts}.${nonceHex}.${sigHex}`;
}

// Runtime-only handle for the active WebSocket transport and pending checkpoint resolvers.
// Durable truth always lives in `chrome.storage.local` and `chrome.storage.session`.
const WS_KEEPALIVE_INTERVAL_MS = 20_000; // < 30s Chrome MV3 SW idle limit
const WS_PONG_TIMEOUT_MS = 15_000;
let activeSocket = null;
let socketConnecting = false;
let activeKeepaliveTimer = null;
let lastPongAtMs = 0;
const checkpointResolvers = new Map();

function clearWsKeepalive() {
  if (activeKeepaliveTimer !== null) {
    clearInterval(activeKeepaliveTimer);
    activeKeepaliveTimer = null;
  }
}

function getUtcDateString() {
  return new Date().toISOString().slice(0, 10);
}

/**
 * Normalizes and validates the user's Relay base URL.
 * Enforces HTTPS/WSS for all remote hosts; permits HTTP/WS only on 127.0.0.1 / localhost for dev tests.
 */
export function normalizeRelayEndpoints(rawUrl) {
  const trimmed = String(rawUrl || '').trim().replace(/\/+$/, '');
  if (!trimmed) {
    return null;
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }

  const isLoopback = parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost';
  if (parsed.protocol !== 'https:' && !(isLoopback && parsed.protocol === 'http:')) {
    return null;
  }

  const httpBase = `${parsed.protocol}//${parsed.host}`;
  const wsProto = parsed.protocol === 'https:' ? 'wss:' : 'ws:';
  const wsUrl = `${wsProto}//${parsed.host}/v1/ws`;
  return { httpBase, wsUrl };
}

async function getConfig() {
  const { flowbeamConfig = {} } = await chrome.storage.local.get('flowbeamConfig');
  return {
    ...DEFAULT_CONFIG,
    ...flowbeamConfig,
    autonomyMode: flowbeamConfig.autonomyMode === 'auto' ? 'auto' : 'checkpoint',
    dailyCreditLimit: Number.isFinite(Number(flowbeamConfig.dailyCreditLimit))
      ? Math.max(0, Math.min(10_000, Math.floor(Number(flowbeamConfig.dailyCreditLimit))))
      : DEFAULT_CONFIG.dailyCreditLimit,
    defaultSessionMaxCredits: Number.isFinite(Number(flowbeamConfig.defaultSessionMaxCredits))
      ? Math.max(0, Math.min(5_000, Math.floor(Number(flowbeamConfig.defaultSessionMaxCredits))))
      : DEFAULT_CONFIG.defaultSessionMaxCredits,
  };
}

async function getDailyLedger() {
  const today = getUtcDateString();
  const { flowbeamDailyLedger } = await chrome.storage.local.get('flowbeamDailyLedger');
  if (!flowbeamDailyLedger || flowbeamDailyLedger.utcDate !== today) {
    const fresh = { utcDate: today, spent: 0, lastJobDelta: 0 };
    await chrome.storage.local.set({ flowbeamDailyLedger: fresh });
    return fresh;
  }
  return {
    utcDate: today,
    spent: Math.max(0, Math.floor(Number(flowbeamDailyLedger.spent) || 0)),
    lastJobDelta: Math.trunc(Number(flowbeamDailyLedger.lastJobDelta) || 0),
  };
}

async function recordDailyCreditSpend(creditsCharged) {
  const delta = Math.max(0, Math.floor(Number(creditsCharged) || 0));
  const ledger = await getDailyLedger();
  const updated = {
    utcDate: ledger.utcDate,
    spent: ledger.spent + delta,
    lastJobDelta: -delta,
  };
  await chrome.storage.local.set({ flowbeamDailyLedger: updated });
  return updated;
}

async function getSafetyState() {
  const now = Date.now();
  const { flowbeamSafety = {} } = await chrome.storage.local.get('flowbeamSafety');
  const rawTimestamps = Array.isArray(flowbeamSafety.burstTimestamps)
    ? flowbeamSafety.burstTimestamps
    : [];
  const burstTimestamps = rawTimestamps.filter(
    (ts) => Number.isFinite(ts) && now - ts < BURST_WINDOW_MS
  );
  const strikes403 = Math.max(0, Math.floor(Number(flowbeamSafety.strikes403) || 0));
  const circuitOpenReason = String(flowbeamSafety.circuitOpenReason || '');

  if (burstTimestamps.length !== rawTimestamps.length) {
    await chrome.storage.local.set({
      flowbeamSafety: { burstTimestamps, strikes403, circuitOpenReason },
    });
  }
  return { burstTimestamps, strikes403, circuitOpenReason };
}

async function recordGenerationBurst() {
  const safety = await getSafetyState();
  const updated = {
    ...safety,
    burstTimestamps: [...safety.burstTimestamps, Date.now()],
    strikes403: 0,
    circuitOpenReason: '',
  };
  await chrome.storage.local.set({ flowbeamSafety: updated });
  return updated;
}

async function record403Strike(reason) {
  const safety = await getSafetyState();
  const strikes403 = safety.strikes403 + 1;
  const circuitOpenReason =
    strikes403 >= MAX_CONSECUTIVE_403_STRIKES
      ? reason || '2 consecutive HTTP 403 responses tripped the FlowBeam circuit breaker.'
      : safety.circuitOpenReason;
  const updated = {
    ...safety,
    strikes403,
    circuitOpenReason,
  };
  await chrome.storage.local.set({ flowbeamSafety: updated });
  return updated;
}

async function resetCircuitBreaker() {
  const safety = await getSafetyState();
  const updated = {
    ...safety,
    strikes403: 0,
    circuitOpenReason: '',
  };
  await chrome.storage.local.set({ flowbeamSafety: updated });
  await chrome.storage.local.remove('flowbeamTelemetry');
  await ensureRelayWebSocket();
  const telemetry = await refreshAndPublishTelemetry();
  return { safety: updated, telemetry };
}

async function updateBadgeForState(telemetry, checkpointCount = 0) {
  if (checkpointCount > 0) {
    await chrome.action.setBadgeText({ text: String(checkpointCount) });
    await chrome.action.setBadgeBackgroundColor({ color: '#D97706' });
    return;
  }
  const tabState = telemetry?.health?.tabState || 'offline';
  if (tabState === 'circuit_open' || tabState === 'captcha_paused') {
    await chrome.action.setBadgeText({ text: '!' });
    await chrome.action.setBadgeBackgroundColor({ color: '#DC2626' });
  } else if (tabState === 'login_required') {
    await chrome.action.setBadgeText({ text: 'AUTH' });
    await chrome.action.setBadgeBackgroundColor({ color: '#D97706' });
  } else if (tabState === 'connected') {
    await chrome.action.setBadgeText({ text: 'ON' });
    await chrome.action.setBadgeBackgroundColor({ color: '#059669' });
  } else {
    await chrome.action.setBadgeText({ text: '' });
  }
}

export function isFlowProjectUrl(rawUrl) {
  return (
    typeof rawUrl === 'string' &&
    /^https:\/\/flow\.google\.com\/(?:[^?#]*\/)?project\/[A-Za-z0-9_-]+/i.test(rawUrl)
  );
}

/**
 * Selects and pins a target Google Flow tab across multi-tab browser sessions:
 *  - Keeps `pinnedTabId` whenever that tab still exists on `https://flow.google.com/*`
 *    (and either is already on a `/project/<id>` canvas or no `/project/<id>` tab is open),
 *    ignoring focus changes to newly opened Flow tabs.
 *  - Otherwise prefers open `/project/<id>` canvas tabs over the Flow home screen,
 *    using `tab.active` strictly as a tiebreaker when establishing a new pin.
 */
export function selectStickyFlowTab(tabs, pinnedTabId = null) {
  const validTabs = Array.isArray(tabs)
    ? tabs.filter(
        (t) =>
          t &&
          typeof t.id === 'number' &&
          (typeof t.url !== 'string' ||
            t.url === '' ||
            t.url.startsWith('https://flow.google.com/'))
      )
    : [];
  if (validTabs.length === 0) {
    return { tab: null, nextPinnedTabId: null };
  }

  const projectTabs = validTabs.filter((t) => isFlowProjectUrl(t.url));
  const pinnedTab =
    typeof pinnedTabId === 'number' ? validTabs.find((t) => t.id === pinnedTabId) || null : null;

  if (pinnedTab && (isFlowProjectUrl(pinnedTab.url) || projectTabs.length === 0)) {
    return { tab: pinnedTab, nextPinnedTabId: pinnedTab.id };
  }

  const pool = projectTabs.length > 0 ? projectTabs : validTabs;
  const chosen = pool.find((t) => t.active) || pool[0];
  return { tab: chosen, nextPinnedTabId: chosen.id };
}

async function resolveTargetFlowTab({ autoCreateBackgroundTab = false } = {}) {
  const [tabs, sessionObj] = await Promise.all([
    chrome.tabs.query({ url: FLOW_ORIGIN_PATTERN }),
    chrome.storage.session.get(['pinnedFlowTabId', 'pinnedFlowProjectUrl']),
  ]);
  const prevPinnedId =
    typeof sessionObj.pinnedFlowTabId === 'number' ? sessionObj.pinnedFlowTabId : null;
  const { tab, nextPinnedTabId } = selectStickyFlowTab(tabs, prevPinnedId);

  if (nextPinnedTabId === null) {
    if (prevPinnedId !== null) {
      await chrome.storage.session.remove('pinnedFlowTabId');
    }
    if (autoCreateBackgroundTab && typeof chrome.tabs?.create === 'function') {
      const targetUrl =
        isFlowProjectUrl(sessionObj.pinnedFlowProjectUrl)
          ? sessionObj.pinnedFlowProjectUrl
          : 'https://flow.google.com/fx/tools/flow';
      try {
        const created = await chrome.tabs.create({ url: targetUrl, active: false });
        if (created && typeof created.id === 'number') {
          await chrome.storage.session.set({ pinnedFlowTabId: created.id });
          const waitUntil = Date.now() + 12_000;
          let latest = created;
          while (Date.now() < waitUntil) {
            await new Promise((r) => setTimeout(r, 400));
            try {
              latest = await chrome.tabs.get(created.id);
              if (latest?.status === 'complete') break;
            } catch {
              break;
            }
          }
          await new Promise((r) => setTimeout(r, 600));
          return latest;
        }
      } catch {
        // Fall through to offline error if browser window is closed
      }
    }
    return null;
  }

  const updates = {};
  if (nextPinnedTabId !== prevPinnedId) {
    updates.pinnedFlowTabId = nextPinnedTabId;
  }
  if (tab?.url && isFlowProjectUrl(tab.url) && tab.url !== sessionObj.pinnedFlowProjectUrl) {
    updates.pinnedFlowProjectUrl = tab.url;
  }
  if (Object.keys(updates).length > 0) {
    await chrome.storage.session.set(updates);
  }
  return tab;
}

async function getFlowTabPinSummary() {
  const [tabs, sessionObj] = await Promise.all([
    chrome.tabs.query({ url: FLOW_ORIGIN_PATTERN }),
    chrome.storage.session.get('pinnedFlowTabId'),
  ]);
  const validTabs = Array.isArray(tabs) ? tabs.filter((t) => t && typeof t.id === 'number') : [];
  const prevPinnedId =
    typeof sessionObj.pinnedFlowTabId === 'number' ? sessionObj.pinnedFlowTabId : null;
  const { tab: pinnedTab, nextPinnedTabId } = selectStickyFlowTab(validTabs, prevPinnedId);

  if (nextPinnedTabId !== prevPinnedId) {
    if (nextPinnedTabId === null) {
      await chrome.storage.session.remove('pinnedFlowTabId');
    } else {
      await chrome.storage.session.set({ pinnedFlowTabId: nextPinnedTabId });
    }
  }

  const activeFlowTab = validTabs.find((t) => t.active) || null;
  return {
    pinnedTabId: pinnedTab?.id ?? null,
    pinnedIsProject: Boolean(pinnedTab && isFlowProjectUrl(pinnedTab.url)),
    flowTabCount: validTabs.length,
    activeFlowTabId: activeFlowTab?.id ?? null,
  };
}

async function pinActiveFlowTab() {
  const tabs = await chrome.tabs.query({ url: FLOW_ORIGIN_PATTERN });
  const validTabs = Array.isArray(tabs) ? tabs.filter((t) => t && typeof t.id === 'number') : [];
  if (validTabs.length === 0) {
    await chrome.storage.session.remove('pinnedFlowTabId');
    return { ok: false, error: 'No open https://flow.google.com/ tab found.' };
  }
  const chosen =
    validTabs.find((t) => t.active) ||
    validTabs.find((t) => isFlowProjectUrl(t.url)) ||
    validTabs[0];
  const updates = { pinnedFlowTabId: chosen.id };
  if (chosen.url && isFlowProjectUrl(chosen.url)) {
    updates.pinnedFlowProjectUrl = chosen.url;
  }
  await chrome.storage.session.set(updates);
  const telemetry = await refreshAndPublishTelemetry();
  const tabPin = await getFlowTabPinSummary();
  return { ok: true, pinnedTabId: chosen.id, telemetry, tabPin };
}

async function dispatchToFlowTab(intent, allowFailover = true) {
  const tab = await resolveTargetFlowTab({
    autoCreateBackgroundTab: Boolean(intent && intent.action && intent.action !== 'flow_status'),
  });
  if (!tab || typeof tab.id !== 'number') {
    return {
      ok: false,
      code: 'FLOW_TAB_OFFLINE',
      error: 'No open https://flow.google.com tab found in this Chrome profile.',
    };
  }

  try {
    const response = await chrome.tabs.sendMessage(tab.id, {
      target: 'FLOWBEAM_CONTENT',
      intent: { action: 'flow_status' },
    });
    if (!response || response.contentBuild !== SW_BUILD) {
      await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        files: ['content-script.js'],
      });
    }
    if (intent.action === 'flow_status' && response && response.contentBuild === SW_BUILD) {
      return response;
    }
    const finalResponse = await chrome.tabs.sendMessage(tab.id, {
      target: 'FLOWBEAM_CONTENT',
      intent,
    });
    return finalResponse || { ok: false, error: 'Empty response from Flow content script.' };
  } catch (err) {
    const firstMsg = err instanceof Error ? err.message : String(err || '');
    if (allowFailover && /No tab with id|tab was closed/i.test(firstMsg)) {
      await chrome.storage.session.remove('pinnedFlowTabId');
      return dispatchToFlowTab(intent, false);
    }
    // Content script may not be injected yet or had its context invalidated on extension reload
    try {
      await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        files: ['content-script.js'],
      });
      const retryResponse = await chrome.tabs.sendMessage(tab.id, {
        target: 'FLOWBEAM_CONTENT',
        intent,
      });
      return retryResponse || { ok: false, error: 'No response after content script injection.' };
    } catch (injectErr) {
      const injectMsg = injectErr instanceof Error ? injectErr.message : 'Unable to reach Flow tab.';
      if (allowFailover && /No tab with id|tab was closed/i.test(injectMsg)) {
        await chrome.storage.session.remove('pinnedFlowTabId');
        return dispatchToFlowTab(intent, false);
      }
      return {
        ok: false,
        code: 'CONTENT_SCRIPT_UNREACHABLE',
        error: injectMsg,
      };
    }
  }
}

async function buildMergedTelemetry(rawTabStatus = null) {
  const [config, ledger, safety, storedTelemetryObj, sessionObj] = await Promise.all([
    getConfig(),
    getDailyLedger(),
    getSafetyState(),
    chrome.storage.local.get('flowbeamTelemetry'),
    chrome.storage.session.get(['activeSessionMeta', 'checkpointQueue']),
  ]);

  const prev = storedTelemetryObj.flowbeamTelemetry || {};
  let liveTab = rawTabStatus;
  if (!liveTab) {
    const probe = await dispatchToFlowTab({ action: 'flow_status' });
    if (probe && probe.ok && probe.status) {
      liveTab = probe.status;
    } else {
      liveTab = {
        tabState: 'offline',
        accountAlias: prev.accountAlias || 'FLOW-USER',
        planTier: prev.planTier || 'UNKNOWN',
        flowCredits: prev.flowCredits || { remaining: null, monthlyAllowance: null },
        modelsLive: prev.modelsLive || {},
      };
    }
  }

  const circuitTripped =
    safety.strikes403 >= MAX_CONSECUTIVE_403_STRIKES || Boolean(safety.circuitOpenReason);

  const effectiveTabState = circuitTripped ? 'circuit_open' : liveTab.tabState || 'offline';

  const sessionMeta = sessionObj.activeSessionMeta || {};
  const isUnexpiringSession = Boolean(sessionMeta.unexpiring || sessionMeta.ttlSec === 0);
  const remainingTtl =
    !isUnexpiringSession && sessionMeta.expiresAt
      ? Math.max(0, Math.floor((Date.parse(sessionMeta.expiresAt) - Date.now()) / 1_000))
      : 0;

  const hasValidPrevCredits =
    prev.flowCredits &&
    !(prev.flowCredits.remaining === 0 && !prev.flowCredits.monthlyAllowance);

  const liveHasCredits =
    liveTab.flowCredits &&
    liveTab.flowCredits.remaining !== null &&
    liveTab.flowCredits.remaining !== undefined;
  const fallbackCredits = hasValidPrevCredits ? prev.flowCredits : null;
  const activeCreditsSource = liveHasCredits ? liveTab.flowCredits : fallbackCredits;

  const sanitized = sanitizeAccountTelemetry({
    updatedAt: new Date().toISOString(),
    accountAlias: config.accountAliasOverride || liveTab.accountAlias || prev.accountAlias || 'FLOW-USER',
    planTier: liveTab.planTier || prev.planTier || 'UNKNOWN',
    autonomyMode: config.autonomyMode,
    flowCredits: {
      remaining: activeCreditsSource?.remaining ?? null,
      monthlyAllowance: activeCreditsSource?.monthlyAllowance ?? null,
      ...(activeCreditsSource?.aiCredits !== null && activeCreditsSource?.aiCredits !== undefined
        ? { aiCredits: activeCreditsSource.aiCredits }
        : {}),
      lastJobDelta: ledger.lastJobDelta,
    },
    sessionBudget: {
      spent: sessionMeta.spent || 0,
      limit: sessionMeta.maxSessionCredits || config.defaultSessionMaxCredits,
      ttlSec: remainingTtl,
      ...(isUnexpiringSession && sessionMeta.tokenPreview ? { unexpiring: true } : {}),
    },
    dailyBudget: {
      spent: ledger.spent,
      limit: config.dailyCreditLimit,
    },
    modelsLive:
      liveTab.modelsLive && Object.keys(liveTab.modelsLive).length > 0
        ? liveTab.modelsLive
        : prev.modelsLive || {},
    health: {
      tabState: effectiveTabState,
      burst10mCount: safety.burstTimestamps.length,
      strikes403: safety.strikes403,
    },
  });

  await chrome.storage.local.set({ flowbeamTelemetry: sanitized });
  const queueLen = Array.isArray(sessionObj.checkpointQueue) ? sessionObj.checkpointQueue.length : 0;
  await updateBadgeForState(sanitized, queueLen);
  return sanitized;
}

async function refreshAndPublishTelemetry(rawTabStatus = null) {
  const telemetry = await buildMergedTelemetry(rawTabStatus);
  if (activeSocket && activeSocket.readyState === WebSocket.OPEN) {
    try {
      activeSocket.send(JSON.stringify({ type: 'status_snapshot', telemetry }));
    } catch {
      // Socket reconnect handled on next heartbeat
    }
  }
  return telemetry;
}

function base64ToUint8Array(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

const MAX_DEFERRED_ASSET_BYTES = 50 * 1024 * 1024;

function isFlowOriginHost(host) {
  return (
    host === 'flow.google.com' ||
    host.endsWith('.flow.google.com') ||
    host === 'labs.google' ||
    host.endsWith('.labs.google')
  );
}

function isAllowedGoogleMediaCdnHost(host) {
  return (
    host === 'storage.googleapis.com' ||
    host.endsWith('.googleusercontent.com') ||
    host.endsWith('.googlevideo.com') ||
    host.endsWith('.ggpht.com') ||
    host.endsWith('.gstatic.com') ||
    host === 'flow-content.google' ||
    host.endsWith('.flow-content.google')
  );
}

function isAllowedDeferredMediaUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'https:') return false;
    const host = parsed.hostname.toLowerCase();
    return isFlowOriginHost(host) || isAllowedGoogleMediaCdnHost(host);
  } catch {
    return false;
  }
}

async function uploadAssetBlobToRelay(assetId, contentType, sha256, base64Data, deferredMediaUrl = '') {
  const config = await getConfig();
  const endpoints = normalizeRelayEndpoints(config.relayUrl);
  if (!endpoints || !config.adminSecret) {
    return { ok: false, error: 'Relay URL or Admin Pairing Secret is not configured.' };
  }

  const uploadUrl = `${endpoints.httpBase}/v1/assets/${encodeURIComponent(assetId)}`;

  if (deferredMediaUrl) {
    if (!isAllowedDeferredMediaUrl(deferredMediaUrl)) {
      return { ok: false, error: 'Deferred media URL is outside allowlisted Google Flow media hosts.' };
    }

    const initialHost = new URL(deferredMediaUrl).hostname.toLowerCase();
    const isFlowHost = isFlowOriginHost(initialHost);
    let swFailureDetail = '';

    // Tier 2: Fetch inside Service Worker (exempt from page connect-src CSP; follows /asb/ 302 -> CDN)
    try {
      const mediaResp = await fetch(deferredMediaUrl, {
        credentials: isFlowHost ? 'include' : 'omit',
        redirect: 'follow',
      });
      if (mediaResp.url && !isAllowedDeferredMediaUrl(mediaResp.url)) {
        await mediaResp.body?.cancel?.().catch(() => {});
        return { ok: false, error: 'Post-redirect media URL is outside allowlisted Google Flow media hosts.' };
      }
      if (mediaResp.ok) {
        const declaredLen = Number(mediaResp.headers.get('content-length') || '0');
        if (Number.isFinite(declaredLen) && declaredLen > MAX_DEFERRED_ASSET_BYTES) {
          await mediaResp.body?.cancel?.().catch(() => {});
          return { ok: false, error: `Asset exceeds 50 MB export cap (${declaredLen} bytes).` };
        }
        const mediaType = mediaResp.headers.get('content-type') || 'video/mp4';
        const buf = await mediaResp.arrayBuffer();
        if (buf.byteLength > MAX_DEFERRED_ASSET_BYTES) {
          return { ok: false, error: `Asset exceeds 50 MB export cap (${buf.byteLength} bytes).` };
        }
        const digestBuf = await crypto.subtle.digest('SHA-256', buf);
        const computedSha = Array.from(new Uint8Array(digestBuf), (b) =>
          b.toString(16).padStart(2, '0')
        ).join('');
        const blob = new Blob([buf], { type: mediaType });

        const putResp = await fetch(uploadUrl, {
          method: 'PUT',
          headers: {
            Authorization: `Bearer ${config.adminSecret}`,
            'Content-Type': mediaType,
            'x-flowbeam-sha256': computedSha,
          },
          body: blob,
        });
        if (!putResp.ok) {
          return { ok: false, error: `Relay asset upload failed with HTTP ${putResp.status}.` };
        }
        return {
          ok: true,
          contentType: mediaType,
          byteLength: buf.byteLength,
          sha256: computedSha,
        };
      }
      let finalHost = initialHost;
      try {
        if (mediaResp.url) finalHost = new URL(mediaResp.url).hostname.toLowerCase();
      } catch {
        // ignore URL parse error
      }
      swFailureDetail = `HTTP ${mediaResp.status} from ${finalHost}`;
    } catch (swErr) {
      swFailureDetail = swErr instanceof Error ? swErr.message : 'network error';
    }

    if (isFlowHost) {
      return {
        ok: false,
        error: `Service worker media stream fetch failed (${swFailureDetail}). Reload FlowBeam at chrome://extensions so updated media CDN host permissions take effect.`,
      };
    }

    // Tier 3: Relay ingests a pre-signed Google media CDN URL directly over HTTPS (zero cookies)
    const relayFetchResp = await fetch(uploadUrl, {
      method: 'PUT',
      headers: {
        Authorization: `Bearer ${config.adminSecret}`,
        'x-flowbeam-source-url': deferredMediaUrl,
      },
      body: '',
    });
    let relayData = null;
    try {
      relayData = await relayFetchResp.json();
    } catch {
      relayData = null;
    }
    if (!relayFetchResp.ok || !relayData?.ok) {
      return {
        ok: false,
        error:
          relayData?.error ||
          `Relay pre-signed asset ingestion failed with HTTP ${relayFetchResp.status}.`,
      };
    }
    return {
      ok: true,
      contentType: relayData.contentType || 'video/mp4',
      byteLength: relayData.byteLength || 0,
      sha256: relayData.sha256 || '',
    };
  }

  const bytes = base64ToUint8Array(base64Data);
  const blob = new Blob([bytes], { type: contentType || 'application/octet-stream' });

  const resp = await fetch(uploadUrl, {
    method: 'PUT',
    headers: {
      Authorization: `Bearer ${config.adminSecret}`,
      'Content-Type': contentType || 'application/octet-stream',
      'x-flowbeam-sha256': sha256 || '',
    },
    body: blob,
  });

  if (!resp.ok) {
    return {
      ok: false,
      error: `Relay asset upload failed with HTTP ${resp.status}.`,
    };
  }
  return {
    ok: true,
    contentType: contentType || 'application/octet-stream',
    byteLength: bytes.byteLength,
    sha256: sha256 || '',
  };
}

async function enqueueCheckpointApproval(jobId, intent, quotedCredits) {
  const { checkpointQueue = [] } = await chrome.storage.session.get('checkpointQueue');
  const item = {
    jobId,
    intent: {
      action: intent.action,
      mediaType: intent.mediaType || 'video',
      model: intent.model || '',
      maxCredits: intent.maxCredits ?? 50,
      promptPreview: String(intent.prompt || intent.assetId || '').slice(0, 140),
    },
    quotedCredits,
    createdAt: new Date().toISOString(),
  };

  const nextQueue = [...checkpointQueue.filter((q) => q.jobId !== jobId), item];
  await chrome.storage.session.set({ checkpointQueue: nextQueue });
  const { flowbeamTelemetry } = await chrome.storage.local.get('flowbeamTelemetry');
  await updateBadgeForState(flowbeamTelemetry, nextQueue.length);

  return new Promise((resolve) => {
    const timer = setTimeout(async () => {
      checkpointResolvers.delete(jobId);
      await removeCheckpointItem(jobId);
      resolve({ approved: false, reason: 'Checkpoint approval timed out after 120s.' });
    }, CHECKPOINT_TIMEOUT_MS);

    checkpointResolvers.set(jobId, {
      resolve: async (decision) => {
        clearTimeout(timer);
        checkpointResolvers.delete(jobId);
        await removeCheckpointItem(jobId);
        resolve(decision);
      },
    });
  });
}

async function removeCheckpointItem(jobId) {
  const { checkpointQueue = [] } = await chrome.storage.session.get('checkpointQueue');
  const filtered = checkpointQueue.filter((item) => item.jobId !== jobId);
  await chrome.storage.session.set({ checkpointQueue: filtered });
  const { flowbeamTelemetry } = await chrome.storage.local.get('flowbeamTelemetry');
  await updateBadgeForState(flowbeamTelemetry, filtered.length);
}

async function sleepWithJitter(minMs, maxMs) {
  const delayMs = computeHumanJitterMs(minMs, maxMs);
  await chrome.storage.session.set({
    activeJitter: { delayMs, startedAt: new Date().toISOString() },
  });
  await new Promise((resolve) => setTimeout(resolve, delayMs));
  await chrome.storage.session.remove('activeJitter');
  return delayMs;
}

/**
 * Executes a validated agent intent against the local Flow tab with all 5 Zero-Trust guards.
 */
async function executeValidatedIntent(jobId, rawPayload) {
  const validation = validateAgentIntent(rawPayload);
  if (!validation.ok) {
    const telemetry = await refreshAndPublishTelemetry();
    return { ok: false, error: validation.error, creditsCharged: 0, telemetry };
  }

  const intent = validation.intent;
  const [config, ledger, safety] = await Promise.all([
    getConfig(),
    getDailyLedger(),
    getSafetyState(),
  ]);

  // 1. Read-only intents bypass credit & jitter gates
  if (intent.action === 'flow_status') {
    const telemetry = await refreshAndPublishTelemetry();
    return { ok: true, result: telemetry, creditsCharged: 0, telemetry };
  }

  if (intent.action === 'flow_list_assets') {
    const res = await dispatchToFlowTab(intent);
    const telemetry = await refreshAndPublishTelemetry(res.status || null);
    if (!res.ok) {
      return { ok: false, error: res.error, creditsCharged: 0, telemetry };
    }
    return {
      ok: true,
      result: { assets: res.assets || [], count: res.count || 0 },
      creditsCharged: 0,
      telemetry,
    };
  }

  // 2. Circuit breaker check before any composer/export interaction
  if (safety.strikes403 >= MAX_CONSECUTIVE_403_STRIKES || safety.circuitOpenReason) {
    const telemetry = await refreshAndPublishTelemetry();
    return {
      ok: false,
      error:
        safety.circuitOpenReason ||
        'Circuit breaker open after 2 consecutive HTTP 403 responses. Reset in FlowBeam popup after inspecting Flow tab.',
      creditsCharged: 0,
      telemetry,
    };
  }

  if (intent.action === 'flow_quote') {
    const quoteRes = await dispatchToFlowTab(intent);
    const telemetry = await refreshAndPublishTelemetry(quoteRes.status || null);
    if (!quoteRes.ok) {
      return { ok: false, error: quoteRes.error, creditsCharged: 0, telemetry };
    }
    const { status: _omitted, ...cleanQuote } = quoteRes;
    return { ok: true, result: cleanQuote, creditsCharged: 0, telemetry };
  }

  if (intent.action === 'flow_download_asset') {
    const isPaid4k = intent.exportTier === '4k_upscaled_paid' && intent.allowPaid4k;
    const requiredCredits = isPaid4k ? 50 : 0;

    if (requiredCredits > 0 && ledger.spent + requiredCredits > config.dailyCreditLimit) {
      const telemetry = await refreshAndPublishTelemetry();
      return {
        ok: false,
        error: `4K export requires 50 credits, exceeding daily limit (${ledger.spent}/${config.dailyCreditLimit}).`,
        creditsCharged: 0,
        telemetry,
      };
    }

    if (requiredCredits > 0 && config.autonomyMode === 'checkpoint') {
      const decision = await enqueueCheckpointApproval(jobId, intent, requiredCredits);
      if (!decision.approved) {
        const telemetry = await refreshAndPublishTelemetry();
        return { ok: false, error: decision.reason || 'Rejected at Checkpoint.', creditsCharged: 0, telemetry };
      }
    }

    const dlRes = await dispatchToFlowTab(intent);
    if (!dlRes.ok) {
      if (dlRes.httpStatus === 403 || dlRes.code === 'HTTP_403_STRIKE') {
        await record403Strike(dlRes.error);
      }
      const telemetry = await refreshAndPublishTelemetry(dlRes.status || null);
      return { ok: false, error: dlRes.error, creditsCharged: 0, telemetry };
    }

    const upload = await uploadAssetBlobToRelay(
      dlRes.assetId,
      dlRes.contentType,
      dlRes.sha256,
      dlRes.base64Data,
      dlRes.deferredMediaUrl || ''
    );
    if (!upload.ok) {
      const telemetry = await refreshAndPublishTelemetry(dlRes.status || null);
      return { ok: false, error: upload.error, creditsCharged: 0, telemetry };
    }

    if (dlRes.creditsCharged > 0) {
      await recordDailyCreditSpend(dlRes.creditsCharged);
    }

    const telemetry = await refreshAndPublishTelemetry(dlRes.status || null);
    return {
      ok: true,
      result: {
        assetId: dlRes.assetId,
        exportTier: dlRes.exportTier,
        contentType: upload.contentType || dlRes.contentType || 'video/mp4',
        byteLength: upload.byteLength ?? dlRes.byteLength ?? 0,
        sha256: upload.sha256 || dlRes.sha256 || '',
        uploaded: true,
      },
      creditsCharged: dlRes.creditsCharged || 0,
      telemetry,
    };
  }

  // 3. flow_generate: enforce 10m burst ceiling, daily credit cap, DOM pre-quote, Checkpoint, and 15-35s CSPRNG jitter
  if (safety.burstTimestamps.length >= MAX_BURST_10M) {
    const telemetry = await refreshAndPublishTelemetry();
    return {
      ok: false,
      error: `Rolling 10-minute burst limit reached (${MAX_BURST_10M}/${MAX_BURST_10M} generations). Cooling down to protect Flow account.`,
      creditsCharged: 0,
      telemetry,
    };
  }

  if (ledger.spent + intent.maxCredits > config.dailyCreditLimit) {
    const telemetry = await refreshAndPublishTelemetry();
    return {
      ok: false,
      error: `Daily credit ceiling exceeded (${ledger.spent} spent + ${intent.maxCredits} maxCredits > ${config.dailyCreditLimit} daily limit).`,
      creditsCharged: 0,
      telemetry,
    };
  }

  // Pre-verify live DOM quote before waiting or prompting human Checkpoint
  const preQuote = await dispatchToFlowTab({ ...intent, action: 'flow_quote' });
  if (!preQuote.ok) {
    const telemetry = await refreshAndPublishTelemetry(preQuote.status || null);
    return { ok: false, error: preQuote.error, creditsCharged: 0, telemetry };
  }
  if (!preQuote.withinBudget) {
    const telemetry = await refreshAndPublishTelemetry(preQuote.status || null);
    return {
      ok: false,
      error: `Live Flow composer quoted ${preQuote.quotedCredits} credits, exceeding intent maxCredits (${intent.maxCredits}).`,
      creditsCharged: 0,
      telemetry,
    };
  }

  if (config.autonomyMode === 'checkpoint' && preQuote.quotedCredits > 0) {
    const decision = await enqueueCheckpointApproval(jobId, intent, preQuote.quotedCredits);
    if (!decision.approved) {
      const telemetry = await refreshAndPublishTelemetry();
      return {
        ok: false,
        error: decision.reason || 'Generation rejected by user in Checkpoint mode.',
        creditsCharged: 0,
        telemetry,
      };
    }
  }

  const jitterAppliedMs = await sleepWithJitter(
    DEFAULT_JITTER_RANGE_MS.minMs,
    DEFAULT_JITTER_RANGE_MS.maxMs
  );

  const genRes = await dispatchToFlowTab(intent);
  if (!genRes.ok) {
    if (genRes.httpStatus === 403 || genRes.code === 'HTTP_403_STRIKE') {
      await record403Strike(genRes.error);
    }
    const telemetry = await refreshAndPublishTelemetry(genRes.status || null);
    return { ok: false, error: genRes.error, creditsCharged: 0, telemetry };
  }

  await recordGenerationBurst();
  const charged = Math.max(0, Math.floor(Number(genRes.creditsCharged) || 0));
  if (charged > 0) {
    await recordDailyCreditSpend(charged);
  }

  const telemetry = await refreshAndPublishTelemetry(genRes.status || null);
  return {
    ok: true,
    result: {
      asset: genRes.asset,
      quotedCredits: genRes.quotedCredits,
      creditsCharged: charged,
      jitterAppliedMs,
    },
    creditsCharged: charged,
    telemetry,
  };
}

async function setWsMeta(patch) {
  const { wsConnectionMeta = {} } = await chrome.storage.session.get('wsConnectionMeta');
  const next = {
    ...wsConnectionMeta,
    ...patch,
    updatedAt: new Date().toISOString(),
  };
  await chrome.storage.session.set({ wsConnectionMeta: next });
  return next;
}

async function ensureRelayWebSocket(forceReconnect = false) {
  if (forceReconnect && activeSocket) {
    clearWsKeepalive();
    try {
      activeSocket.close(1000, 'Config updated');
    } catch {
      // Ignore close error on stale socket
    }
    activeSocket = null;
  }

  if (
    activeSocket &&
    (activeSocket.readyState === WebSocket.OPEN || activeSocket.readyState === WebSocket.CONNECTING)
  ) {
    return { ok: true, state: activeSocket.readyState === WebSocket.OPEN ? 'connected' : 'connecting' };
  }

  if (socketConnecting) {
    return { ok: true, state: 'connecting' };
  }

  const config = await getConfig();
  const endpoints = normalizeRelayEndpoints(config.relayUrl);
  if (!endpoints || !config.adminSecret) {
    clearWsKeepalive();
    await setWsMeta({ state: 'unconfigured', lastError: '' });
    return { ok: false, state: 'unconfigured' };
  }

  socketConnecting = true;
  await setWsMeta({ state: 'connecting', relayOrigin: endpoints.httpBase, lastError: '' });

  try {
    // Replay-guarded HMAC-SHA256 ticket (upgraded from legacy flowbeam-secret. subprotocol).
    const wsAuthSubprotocol = await mintWsHmacSubprotocol(config.adminSecret);
    const ws = new WebSocket(endpoints.wsUrl, ['flowbeam-v1', wsAuthSubprotocol]);
    activeSocket = ws;

    ws.addEventListener('open', async () => {
      socketConnecting = false;
      lastPongAtMs = Date.now();
      clearWsKeepalive();
      // Chrome 116+ MV3 keeps the Service Worker alive while WebSocket traffic occurs < 30s
      activeKeepaliveTimer = setInterval(() => {
        if (activeSocket !== ws || ws.readyState !== WebSocket.OPEN) {
          clearWsKeepalive();
          return;
        }
        if (Date.now() - lastPongAtMs > WS_KEEPALIVE_INTERVAL_MS + WS_PONG_TIMEOUT_MS) {
          clearWsKeepalive();
          ensureRelayWebSocket(true).catch(() => {});
          return;
        }
        try {
          ws.send(JSON.stringify({ type: 'ping', ts: new Date().toISOString() }));
        } catch {
          clearWsKeepalive();
        }
      }, WS_KEEPALIVE_INTERVAL_MS);

      await setWsMeta({ state: 'connected', lastHeartbeatAt: new Date().toISOString(), lastError: '' });
      await refreshAndPublishTelemetry();
    });

    ws.addEventListener('message', (event) => {
      lastPongAtMs = Date.now();
      (async () => {
        let msg;
        try {
          msg = JSON.parse(String(event.data || '{}'));
        } catch {
          return;
        }

        if (msg.type === 'pong') {
          await setWsMeta({ state: 'connected', lastHeartbeatAt: new Date().toISOString(), lastError: '' });
          return;
        }

        if (msg.type === 'ping') {
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: 'pong', ts: new Date().toISOString() }));
          }
          return;
        }

        if (msg.type === 'job_dispatch' || msg.type === 'intent') {
          const jobId = String(msg.jobId || '');
          const intentPayload = msg.intent || msg.payload || {};
          if (!jobId) return;

          let outcome;
          try {
            outcome = await executeValidatedIntent(jobId, intentPayload);
          } catch (err) {
            outcome = {
              ok: false,
              error: err instanceof Error ? err.message : 'Unhandled extension job execution error.',
              creditsCharged: 0,
            };
          }
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(
              JSON.stringify({
                type: 'job_result',
                jobId,
                ok: outcome.ok,
                ...(outcome.ok ? { result: outcome.result } : { error: outcome.error }),
                creditsCharged: outcome.creditsCharged || 0,
                ...(outcome.telemetry ? { telemetry: outcome.telemetry } : {}),
              })
            );
          }
        }
      })();
    });

    ws.addEventListener('close', async (ev) => {
      socketConnecting = false;
      if (activeSocket === ws) {
        clearWsKeepalive();
        activeSocket = null;
      }
      await setWsMeta({
        state: 'disconnected',
        lastError: ev.reason ? `Closed (${ev.code}): ${ev.reason}` : `Closed (${ev.code})`,
      });
    });

    ws.addEventListener('error', async () => {
      socketConnecting = false;
      if (activeSocket === ws) {
        clearWsKeepalive();
      }
      await setWsMeta({
        state: 'error',
        lastError: 'WebSocket connection failed. Check Relay URL and Admin Pairing Secret.',
      });
    });

    return { ok: true, state: 'connecting' };
  } catch (err) {
    socketConnecting = false;
    clearWsKeepalive();
    activeSocket = null;
    const message = err instanceof Error ? err.message : 'Unable to initialize WebSocket.';
    await setWsMeta({ state: 'error', lastError: message });
    return { ok: false, state: 'error', error: message };
  }
}

async function mintScopedSessionToken(options = {}) {
  const config = await getConfig();
  const endpoints = normalizeRelayEndpoints(config.relayUrl);
  if (!endpoints || !config.adminSecret) {
    return {
      ok: false,
      error: 'Save a valid HTTPS Relay URL and Admin Pairing Secret before minting a token.',
    };
  }

  const telemetry = await buildMergedTelemetry();
  const requestedTtl = options.ttlSec;
  const ttlSec =
    requestedTtl === 0 || requestedTtl === null
      ? 0
      : Number.isInteger(requestedTtl) && requestedTtl >= 1 && requestedTtl <= MAX_SESSION_TTL_SEC
        ? requestedTtl
        : DEFAULT_SESSION_TTL_SEC;
  const isUnexpiring = ttlSec === 0;
  const maxSessionCredits = Number.isInteger(options.maxSessionCredits)
    ? options.maxSessionCredits
    : config.defaultSessionMaxCredits;

  const resp = await fetch(`${endpoints.httpBase}/v1/sessions`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${config.adminSecret}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      ttlSec,
      maxSessionCredits,
      accountAlias: telemetry.accountAlias,
    }),
  });

  let data = null;
  try {
    data = await resp.json();
  } catch {
    data = null;
  }

  if (!resp.ok || !data || typeof data.token !== 'string') {
    return {
      ok: false,
      error: data?.error || `Relay POST /v1/sessions returned HTTP ${resp.status}.`,
    };
  }

  const mintedIso = new Date().toISOString();
  const activeSessionMeta = {
    sessionId: typeof data.sessionId === 'string' ? data.sessionId : '',
    tokenPreview:
      typeof data.tokenPreview === 'string' && data.tokenPreview
        ? data.tokenPreview
        : `${data.token.slice(0, 13)}...${data.token.slice(-4)}`,
    maxSessionCredits,
    spent: 0,
    ttlSec,
    unexpiring: isUnexpiring || Boolean(data.unexpiring),
    expiresAt: isUnexpiring
      ? null
      : data.expiresAt || new Date(Date.now() + ttlSec * 1_000).toISOString(),
    mintedAt: mintedIso,
  };
  const newSessionEntry = {
    sessionId: activeSessionMeta.sessionId,
    tokenPreview: activeSessionMeta.tokenPreview,
    spentCredits: 0,
    maxCredits: maxSessionCredits,
    createdAt: mintedIso,
    expiresAt: activeSessionMeta.expiresAt,
    unexpiring: activeSessionMeta.unexpiring,
    ttlSec,
  };
  const { activeSessionsCache = [] } = await chrome.storage.session.get('activeSessionsCache');
  const prevList = Array.isArray(activeSessionsCache) ? activeSessionsCache : [];
  const nextCache = [
    newSessionEntry,
    ...prevList.filter(
      (s) =>
        s &&
        (newSessionEntry.sessionId
          ? s.sessionId !== newSessionEntry.sessionId
          : s.tokenPreview !== newSessionEntry.tokenPreview)
    ),
  ];
  await chrome.storage.session.set({
    activeSessionMeta,
    activeSessionsCache: nextCache,
  });

  const [liveSessions] = await Promise.all([
    listScopedSessionTokens(),
    refreshAndPublishTelemetry(),
  ]);

  return {
    ok: true,
    sessionId: activeSessionMeta.sessionId,
    tokenPreview: activeSessionMeta.tokenPreview,
    token: data.token,
    expiresAt: activeSessionMeta.expiresAt,
    unexpiring: activeSessionMeta.unexpiring,
    maxSessionCredits,
    ttlSec,
    activeSessions: liveSessions || nextCache,
  };
}

async function listScopedSessionTokens() {
  const config = await getConfig();
  const endpoints = normalizeRelayEndpoints(config.relayUrl);
  if (!endpoints || !config.adminSecret) {
    return null;
  }

  try {
    const resp = await fetch(`${endpoints.httpBase}/v1/sessions`, {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${config.adminSecret}`,
      },
    });
    if (!resp.ok) {
      return null;
    }
    const data = await resp.json();
    if (!data || !Array.isArray(data.sessions)) {
      return null;
    }
    const { activeSessionMeta: cachedMeta } = await chrome.storage.session.get('activeSessionMeta');
    const normalized = data.sessions.map((item) => {
      const preview =
        String(item.tokenPreview || '').includes('...#') &&
        cachedMeta?.tokenPreview &&
        cachedMeta?.maxSessionCredits === item.maxCredits
          ? cachedMeta.tokenPreview
          : item.tokenPreview;
      return {
        sessionId: String(item.sessionId || ''),
        tokenPreview: String(preview || 'fbm_sess_...'),
        spentCredits: Number(item.spentCredits) || 0,
        maxCredits: Number(item.maxCredits) || 0,
        createdAt: item.createdAt || null,
        expiresAt: item.expiresAt || null,
        unexpiring: Boolean(item.unexpiring),
        ttlSec: Number(item.ttlSec) || 0,
      };
    });

    if (normalized.length > 0) {
      const head = normalized[0];
      await chrome.storage.session.set({
        activeSessionMeta: {
          sessionId: head.sessionId,
          tokenPreview: head.tokenPreview,
          maxSessionCredits: head.maxCredits,
          spent: head.spentCredits,
          ttlSec: head.ttlSec,
          unexpiring: head.unexpiring,
          expiresAt: head.expiresAt,
          mintedAt: head.createdAt,
        },
        activeSessionsCache: normalized,
      });
    } else {
      await chrome.storage.session.remove(['activeSessionMeta', 'activeSessionsCache']);
    }
    return normalized;
  } catch {
    return null;
  }
}

async function revokeSingleSessionToken(rawSessionId) {
  const sessionId = String(rawSessionId || '').trim().toLowerCase();
  if (!/^[a-f0-9]{12,64}$/.test(sessionId)) {
    return { ok: false, error: 'Invalid session identifier.' };
  }

  const config = await getConfig();
  const endpoints = normalizeRelayEndpoints(config.relayUrl);
  if (!endpoints || !config.adminSecret) {
    return { ok: false, error: 'Relay URL or Admin Pairing Secret is not configured.' };
  }

  const resp = await fetch(`${endpoints.httpBase}/v1/sessions/${encodeURIComponent(sessionId)}`, {
    method: 'DELETE',
    headers: {
      Authorization: `Bearer ${config.adminSecret}`,
    },
  });

  if (!resp.ok) {
    return {
      ok: false,
      error: `Relay DELETE /v1/sessions/${sessionId} returned HTTP ${resp.status}.`,
    };
  }

  const { activeSessionsCache = [] } = await chrome.storage.session.get('activeSessionsCache');
  if (Array.isArray(activeSessionsCache)) {
    await chrome.storage.session.set({
      activeSessionsCache: activeSessionsCache.filter((s) => s && s.sessionId !== sessionId),
    });
  }

  await listScopedSessionTokens();
  await refreshAndPublishTelemetry();
  return { ok: true, revoked: true, sessionId };
}

async function revokeScopedSessionTokens() {
  const config = await getConfig();
  const endpoints = normalizeRelayEndpoints(config.relayUrl);
  if (!endpoints || !config.adminSecret) {
    await chrome.storage.session.remove(['activeSessionMeta', 'activeSessionsCache']);
    return { ok: false, error: 'Relay URL or Admin Pairing Secret is not configured.' };
  }

  const resp = await fetch(`${endpoints.httpBase}/v1/sessions`, {
    method: 'DELETE',
    headers: {
      Authorization: `Bearer ${config.adminSecret}`,
    },
  });

  await chrome.storage.session.remove(['activeSessionMeta', 'activeSessionsCache']);
  await refreshAndPublishTelemetry();

  if (!resp.ok) {
    return {
      ok: false,
      error: `Relay DELETE /v1/sessions returned HTTP ${resp.status}.`,
    };
  }
  return { ok: true, revoked: true };
}

// ============================================================================
// Top-Level Synchronous Chrome Event Listener Registrations (Mandatory MV3)
// ============================================================================

if (typeof chrome !== 'undefined' && chrome.runtime) {
  if (chrome.runtime.onInstalled) {
    chrome.runtime.onInstalled.addListener((details) => {
      (async () => {
        if (details.reason === 'install') {
          await chrome.storage.local.set({ flowbeamConfig: { ...DEFAULT_CONFIG } });
        }
        await chrome.alarms.create(HEARTBEAT_ALARM, { periodInMinutes: 0.5 });
        await ensureRelayWebSocket();
        await refreshAndPublishTelemetry();
      })();
    });
  }

  if (chrome.runtime.onStartup) {
    chrome.runtime.onStartup.addListener(() => {
      (async () => {
        await chrome.alarms.create(HEARTBEAT_ALARM, { periodInMinutes: 0.5 });
        await ensureRelayWebSocket();
        await refreshAndPublishTelemetry();
      })();
    });
  }

  if (chrome.storage?.local && chrome.alarms) {
    (async () => {
      try {
        await chrome.alarms.create(HEARTBEAT_ALARM, { periodInMinutes: 0.5 });
        await ensureRelayWebSocket();
      } catch {
        // Ignore transient wake errors
      }
    })();
  }

  if (chrome.alarms?.onAlarm) {
    chrome.alarms.onAlarm.addListener((alarm) => {
      if (alarm.name !== HEARTBEAT_ALARM) return;
      (async () => {
        await ensureRelayWebSocket();
        await refreshAndPublishTelemetry();
      })();
    });
  }

  if (chrome.tabs?.onUpdated) {
    chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
      if (changeInfo.status !== 'complete') return;
      (async () => {
        const { pinnedFlowTabId } = await chrome.storage.session.get('pinnedFlowTabId');
        if (
          pinnedFlowTabId === tabId &&
          tab.url &&
          !tab.url.startsWith('https://flow.google.com/')
        ) {
          await chrome.storage.session.remove('pinnedFlowTabId');
          await refreshAndPublishTelemetry();
          return;
        }
        if (!tab.url || !tab.url.startsWith('https://flow.google.com/')) return;
        await ensureRelayWebSocket();
        await refreshAndPublishTelemetry();
      })();
    });
  }

  if (chrome.tabs?.onRemoved) {
    chrome.tabs.onRemoved.addListener((closedTabId) => {
      (async () => {
        const { pinnedFlowTabId } = await chrome.storage.session.get('pinnedFlowTabId');
        if (pinnedFlowTabId === closedTabId) {
          await chrome.storage.session.remove('pinnedFlowTabId');
          await refreshAndPublishTelemetry();
        }
      })();
    });
  }

async function executeProseMirrorMainWorldOp(op, rawText) {
  const text = String(rawText ?? '');
  const excludedSelector =
    'flow-chat-feed, flow-chat-request-bubble, flow-chat-media-gallery, flow-editable-text, flow-agent-centric-nav-rail, flow-agent-session-nav-list, flow-banner, flow-retention-optin-banner, flow-agent-panel, header, nav';

  const isPmEditorView = (obj) =>
    Boolean(
      obj &&
        typeof obj === 'object' &&
        obj.state &&
        typeof obj.state === 'object' &&
        obj.state.doc &&
        obj.state.tr &&
        typeof obj.dispatch === 'function'
    );

  const findPmViewDeep = (root) => {
    if (!root) return null;
    if (isPmEditorView(root.pmViewDesc?.view)) return root.pmViewDesc.view;
    const seeds = [
      root,
      root.parentElement,
      root.closest?.('flow-structured-prompt-text, flow-prompt-box, flow-composer'),
      ...Array.from(typeof root.querySelectorAll === 'function' ? root.querySelectorAll('*') : []).slice(0, 12),
    ].filter(Boolean);

    const visited = new WeakSet();
    const queue = seeds.map((s) => ({ obj: s, depth: 0 }));
    let inspected = 0;

    while (queue.length > 0 && inspected < 350) {
      const { obj, depth } = queue.shift();
      if (!obj || (typeof obj !== 'object' && typeof obj !== 'function')) continue;
      if (visited.has(obj)) continue;
      visited.add(obj);
      inspected += 1;

      if (isPmEditorView(obj)) {
        return obj;
      }
      if (depth >= 3) continue;

      if (Array.isArray(obj)) {
        const cap = Math.min(obj.length, 45);
        for (let i = 0; i < cap; i += 1) {
          const item = obj[i];
          if (item && typeof item === 'object' && !(item instanceof Node) && item !== window) {
            queue.push({ obj: item, depth: depth + 1 });
          }
        }
        continue;
      }

      let keys = [];
      try {
        keys = Object.getOwnPropertyNames(obj).slice(0, 40);
      } catch {
        keys = [];
      }
      for (const k of keys) {
        if (k === 'ownerDocument' || k === 'parentNode' || k === 'parentElement' || k === 'children' || k === 'childNodes' || k === 'view' && obj === document) {
          continue;
        }
        let val = null;
        try {
          val = obj[k];
        } catch {
          val = null;
        }
        if (!val || typeof val !== 'object' || val === window || val === document) continue;
        if (val instanceof Node) continue;
        if (isPmEditorView(val)) return val;
        queue.push({ obj: val, depth: depth + 1 });
      }
    }
    return null;
  };

  const rawCandidates = [
    ...Array.from(document.querySelectorAll('.ProseMirror[contenteditable="true"], .ProseMirror')),
    ...Array.from(
      document.querySelectorAll(
        'flow-structured-prompt-text [contenteditable="true"], [contenteditable="true"][role="textbox"], [contenteditable="true"]'
      )
    ),
  ].filter((el) => !el.closest(excludedSelector));

  // Deduplicate and prefer visible bottom-most composer input
  const uniqueCandidates = Array.from(new Set(rawCandidates)).sort((a, b) => {
    const ra = typeof a.getBoundingClientRect === 'function' ? a.getBoundingClientRect().top : 0;
    const rb = typeof b.getBoundingClientRect === 'function' ? b.getBoundingClientRect().top : 0;
    return rb - ra;
  });

  let editorEl =
    uniqueCandidates.find((c) => c.offsetWidth > 20 && c.offsetHeight > 10) ||
    uniqueCandidates[0] ||
    null;

  if (!editorEl) {
    return { ok: false, reason: 'no_editor_element' };
  }

  let view = findPmViewDeep(editorEl);
  if (!view) {
    for (const cand of uniqueCandidates) {
      const v = findPmViewDeep(cand);
      if (v) {
        editorEl = cand;
        view = v;
        break;
      }
    }
  }

  const selectTrailingEditorRange = (preserveLeadingChips) => {
    const targetBlock = editorEl.querySelector('p') || editorEl;
    const range = document.createRange();
    let hasInlineChip = false;
    if (preserveLeadingChips) {
      const chips = editorEl.querySelectorAll(
        '.direct-command-chip, .attachment-chip, .ingredient-chip, .reference-chip, .frame-chip, [data-flow-attached-asset], [contenteditable="false"]'
      );
      const lastChip = chips.length > 0 ? chips[chips.length - 1] : null;
      if (lastChip) {
        let chipAnchor = lastChip;
        while (
          chipAnchor.parentElement &&
          chipAnchor.parentElement !== editorEl &&
          chipAnchor.parentElement !== targetBlock
        ) {
          chipAnchor = chipAnchor.parentElement;
        }
        if (chipAnchor.parentNode) {
          range.setStartAfter(chipAnchor);
          range.setEnd(chipAnchor.parentNode, chipAnchor.parentNode.childNodes.length);
          hasInlineChip = true;
        }
      }
    }
    if (!hasInlineChip) {
      range.selectNodeContents(targetBlock);
    }
    const sel = window.getSelection?.();
    if (sel) {
      sel.removeAllRanges();
      sel.addRange(range);
      document.dispatchEvent(new Event('selectionchange'));
    }
    return { range, hasInlineChip, targetBlock };
  };

  const pasteTextInMainWorld = (str, preserveLeadingChips) => {
    if (typeof editorEl.focus === 'function') {
      editorEl.focus();
    }
    const { range, hasInlineChip } = selectTrailingEditorRange(preserveLeadingChips);
    const outStr = hasInlineChip && str && !str.startsWith(' ') ? ` ${str}` : str;

    if (!outStr) {
      const delBefore = new InputEvent('beforeinput', {
        bubbles: true,
        cancelable: true,
        composed: true,
        inputType: 'deleteContentBackward',
      });
      editorEl.dispatchEvent(delBefore);
      if (!delBefore.defaultPrevented) {
        range.deleteContents();
      }
      editorEl.dispatchEvent(
        new InputEvent('input', {
          bubbles: true,
          composed: true,
          inputType: 'deleteContentBackward',
        })
      );
      return { ok: true, method: 'main_clear', docTextLen: (editorEl.textContent || '').length };
    }

    const probe = outStr.trim().slice(0, 18);
    if (typeof DataTransfer === 'function' && typeof ClipboardEvent === 'function') {
      const dt = new DataTransfer();
      dt.setData('text/plain', outStr);
      const pasteEv = new ClipboardEvent('paste', {
        bubbles: true,
        cancelable: true,
        composed: true,
        clipboardData: dt,
      });
      editorEl.dispatchEvent(pasteEv);
      if (pasteEv.defaultPrevented && (!probe || (editorEl.textContent || '').includes(probe))) {
        editorEl.dispatchEvent(
          new InputEvent('input', {
            bubbles: true,
            composed: true,
            inputType: 'insertFromPaste',
            data: outStr,
          })
        );
        editorEl.dispatchEvent(
          new KeyboardEvent('keyup', {
            key: ' ',
            code: 'Space',
            bubbles: true,
            composed: true,
          })
        );
        editorEl.dispatchEvent(new Event('change', { bubbles: true }));
        return {
          ok: true,
          method: 'main_paste',
          insertStart: hasInlineChip ? 2 : 1,
          docTextLen: (editorEl.textContent || '').length,
        };
      }

      const beforePaste = new InputEvent('beforeinput', {
        bubbles: true,
        cancelable: true,
        composed: true,
        inputType: 'insertFromPaste',
        data: outStr,
        dataTransfer: dt,
      });
      editorEl.dispatchEvent(beforePaste);
      if (beforePaste.defaultPrevented && (!probe || (editorEl.textContent || '').includes(probe))) {
        return {
          ok: true,
          method: 'main_beforeinput_paste',
          insertStart: hasInlineChip ? 2 : 1,
          docTextLen: (editorEl.textContent || '').length,
        };
      }
    }

    const beforeIns = new InputEvent('beforeinput', {
      bubbles: true,
      cancelable: true,
      composed: true,
      inputType: 'insertText',
      data: outStr,
    });
    editorEl.dispatchEvent(beforeIns);
    if (beforeIns.defaultPrevented && (!probe || (editorEl.textContent || '').includes(probe))) {
      return {
        ok: true,
        method: 'main_beforeinput_text',
        insertStart: hasInlineChip ? 2 : 1,
        docTextLen: (editorEl.textContent || '').length,
      };
    }

    let execOk = false;
    try {
      if (typeof document.execCommand === 'function') {
        execOk = document.execCommand('insertText', false, outStr);
      }
    } catch {
      execOk = false;
    }
    if (!execOk || (probe && !(editorEl.textContent || '').includes(probe))) {
      range.deleteContents();
      const tn = document.createTextNode(outStr);
      range.insertNode(tn);
      range.setStartAfter(tn);
      range.collapse(true);
      const sel = window.getSelection?.();
      if (sel) {
        sel.removeAllRanges();
        sel.addRange(range);
      }
      editorEl.dispatchEvent(
        new InputEvent('input', {
          bubbles: true,
          composed: true,
          inputType: 'insertText',
          data: outStr,
        })
      );
      return {
        ok: true,
        method: 'main_dom_range',
        insertStart: hasInlineChip ? 2 : 1,
        docTextLen: (editorEl.textContent || '').length,
      };
    }

    return {
      ok: true,
      method: 'main_exec_command',
      insertStart: hasInlineChip ? 2 : 1,
      docTextLen: (editorEl.textContent || '').length,
    };
  };

  const collectSubmitButtonCandidates = () => {
    const submitExcluded =
      'flow-chat-feed, flow-chat-request-bubble, flow-chat-media-gallery, flow-video-tile, flow-image-tile, flow-collection-tile, flow-grid-tile-container, flow-agent-centric-nav-rail, flow-agent-session-nav-list, flow-agent-panel, flow-banner, flow-retention-optin-banner, header, nav, .cdk-overlay-pane, .direct-command-chip';
    const explicitBtns = Array.from(
      document.querySelectorAll(
        'button[data-flow-generate], button[data-testid*="generate" i], button.generate-icon-button, button[aria-label="Start generation" i], button[aria-label*="Iniciar generaci" i], button[aria-label="Create" i], button[aria-label^="Create " i], button[aria-label^="Generate" i]'
      )
    );
    let compBox =
      editorEl.closest?.('flow-base-prompt-box, flow-prompt-box, flow-composer') || editorEl;
    if (compBox === editorEl) {
      for (let d = 0; d < 7 && compBox?.parentElement; d += 1) {
        const next = compBox.parentElement;
        if (next.querySelector?.('flow-chat-feed, flow-video-tile, flow-grid-tile-container')) break;
        compBox = next;
      }
    }
    const compBtns = compBox ? Array.from(compBox.querySelectorAll('button')) : [];
    const merged = Array.from(new Set([...compBtns, ...explicitBtns]));
    return merged.map((btn) => {
      const r = typeof btn.getBoundingClientRect === 'function'
        ? btn.getBoundingClientRect()
        : { top: 0, left: 0, width: 0, height: 0 };
      const icons = Array.from(btn.querySelectorAll('mat-icon'))
        .map((i) => (i.textContent || '').trim().toLowerCase())
        .join(',');
      const label = (btn.getAttribute('aria-label') || btn.textContent || '')
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, 36);
      const isDisabled =
        Boolean(btn.disabled) ||
        btn.getAttribute('aria-disabled') === 'true' ||
        Boolean(btn.classList?.contains('mat-mdc-button-disabled'));
      const inExcluded = Boolean(btn.closest?.(submitExcluded));
      const isSubmitMatch =
        !inExcluded &&
        !btn.classList?.contains('settings-trigger-button') &&
        (/^(?:start\s+generation|iniciar\s+generaci|generate|generar|create|crear)/i.test(label) ||
          btn.classList?.contains('generate-icon-button') ||
          /\b(?:arrow_forward|arrow_upward|send|north)\b/.test(icons));
      return {
        btn,
        label,
        icons,
        isDisabled,
        inExcluded,
        isSubmitMatch,
        classes: String(btn.className || '').slice(0, 72),
        rect: [Math.round(r.top), Math.round(r.left), Math.round(r.width), Math.round(r.height)],
      };
    });
  };

  if (op === 'inspect_composer') {
    const ancestors = [];
    let cur = editorEl;
    for (let i = 0; i < 7 && cur && cur !== document.body; i += 1) {
      const r = typeof cur.getBoundingClientRect === 'function'
        ? cur.getBoundingClientRect()
        : { width: 0, height: 0 };
      const cls = String(cur.className || '')
        .trim()
        .split(/\s+/)
        .slice(0, 2)
        .join('.');
      ancestors.push(
        `${cur.tagName.toLowerCase()}${cls ? `.${cls}` : ''}(${Math.round(r.width)}x${Math.round(r.height)})`
      );
      cur = cur.parentElement;
    }
    const btnInfos = collectSubmitButtonCandidates().map(({ btn, ...meta }) => ({
      ...meta,
      hasZoneClick: Boolean(btn.__zone_symbol__clickfalse?.length || btn.__zone_symbol__clicktrue?.length),
      hasNgCtx: Boolean(btn.__ngContext__),
    }));
    const banner = document.querySelector('flow-retention-optin-banner, flow-banner');
    const bannerHeight = banner ? Math.round(banner.getBoundingClientRect?.()?.height || banner.offsetHeight || 0) : 0;
    const bannerButtons =
      banner && bannerHeight > 4
        ? Array.from(banner.querySelectorAll('button')).map((b) =>
            (b.getAttribute('aria-label') || b.textContent || '').replace(/\s+/g, ' ').trim().slice(0, 32)
          )
        : [];
    const chatFeed = document.querySelector('flow-chat-feed');
    const feedChildren = chatFeed ? Array.from(chatFeed.querySelectorAll('*')) : [];
    const feedFlowTags = Array.from(
      new Set(
        feedChildren
          .slice(Math.max(0, feedChildren.length - 120))
          .map((el) => el.tagName?.toLowerCase() || '')
          .filter((t) => t.startsWith('flow-'))
      )
    );
    const lastBubbles = Array.from(document.querySelectorAll('flow-chat-request-bubble'));
    const lastBubble = lastBubbles.length > 0 ? lastBubbles[lastBubbles.length - 1] : null;
    const afterLastBubble = lastBubble?.parentElement?.nextElementSibling || lastBubble?.nextElementSibling || null;
    const redactText = (s) =>
      String(s || '')
        .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+/g, 'ACCT')
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, 140);
    const snackbars = Array.from(
      document.querySelectorAll('.mat-mdc-snack-bar-container, [role="alert"], .cdk-overlay-pane')
    )
      .map((el) => redactText(el.textContent))
      .filter(Boolean)
      .slice(0, 4);
    return {
      ok: true,
      hasPmView: Boolean(view),
      ancestors,
      buttons: btnInfos.slice(0, 14),
      bannerHeight,
      bannerButtons,
      bubblesCount: lastBubbles.length,
      galleriesCount: document.querySelectorAll('flow-chat-media-gallery').length,
      feedTailTags: feedFlowTags.slice(-12),
      afterLastBubbleTag: afterLastBubble?.tagName?.toLowerCase() || 'none',
      afterLastBubbleText: redactText(afterLastBubble?.textContent || ''),
      snackbars,
    };
  }

  if (op === 'submit_composer') {
    const usable = collectSubmitButtonCandidates()
      .filter((c) => c.isSubmitMatch && !c.isDisabled && c.rect[2] >= 12 && c.rect[3] >= 12)
      .sort((a, b) => b.rect[0] - a.rect[0]);
    const chosen = usable[0] || collectSubmitButtonCandidates().find((c) => c.isSubmitMatch && !c.isDisabled);
    if (!chosen) {
      return {
        ok: false,
        reason: 'no_enabled_submit_btn',
        candidates: collectSubmitButtonCandidates()
          .filter((c) => c.isSubmitMatch)
          .map(({ btn: _b, ...m }) => m),
      };
    }
    const target = chosen.btn;
    const cx = chosen.rect[1] + Math.max(4, Math.floor(chosen.rect[2] / 2));
    const cy = chosen.rect[0] + Math.max(4, Math.floor(chosen.rect[3] / 2));
    const evInit = {
      bubbles: true,
      cancelable: true,
      composed: true,
      clientX: cx,
      clientY: cy,
      button: 0,
      buttons: 1,
    };
    if (typeof PointerEvent === 'function') {
      target.dispatchEvent(new PointerEvent('pointerdown', { ...evInit, pointerId: 1, isPrimary: true }));
    }
    target.dispatchEvent(new MouseEvent('mousedown', evInit));
    if (typeof PointerEvent === 'function') {
      target.dispatchEvent(
        new PointerEvent('pointerup', { ...evInit, buttons: 0, pointerId: 1, isPrimary: true })
      );
    }
    target.dispatchEvent(new MouseEvent('mouseup', { ...evInit, buttons: 0 }));
    target.click();
    return {
      ok: true,
      clickedLabel: chosen.label,
      icons: chosen.icons,
      rect: chosen.rect,
      classes: chosen.classes,
    };
  }

  const ensureProseMirrorFocusedState = () => {
    if (typeof editorEl.focus === 'function') {
      editorEl.focus();
    }
    if (!editorEl.classList?.contains('ProseMirror-focused')) {
      editorEl.dispatchEvent(new FocusEvent('focus', { bubbles: false, composed: true }));
      editorEl.dispatchEvent(new FocusEvent('focusin', { bubbles: true, composed: true }));
    }
  };

  try {
    if (!view) {
      if (op === 'trigger_slash') {
        ensureProseMirrorFocusedState();
        return { ok: false, reason: 'defer_to_dom_slash' };
      }

      if (op === 'confirm_slash') {
        ensureProseMirrorFocusedState();
        const enterDown = new KeyboardEvent('keydown', {
          key: 'Enter',
          code: 'Enter',
          keyCode: 13,
          which: 13,
          bubbles: true,
          cancelable: true,
        });
        const handled = !editorEl.dispatchEvent(enterDown);
        editorEl.dispatchEvent(
          new KeyboardEvent('keyup', {
            key: 'Enter',
            code: 'Enter',
            keyCode: 13,
            which: 13,
            bubbles: true,
            cancelable: true,
          })
        );
        return { ok: true, method: 'main_key_enter', handled, docText: editorEl.textContent || '' };
      }

      if (op === 'set_prompt') {
        // Restore ProseMirror's view.focused = true (.ProseMirror-focused) via synthetic FocusEvent('focus')
        // so ProseMirror's DOMObserver actively observes and flushes <p> text mutations in background tabs!
        ensureProseMirrorFocusedState();
        await new Promise((r) => setTimeout(r, 25));

        const targetP = editorEl.querySelector('p') || editorEl;
        const inlineChips = editorEl.querySelectorAll(
          '.direct-command-chip, .attachment-chip, .ingredient-chip, .reference-chip, .frame-chip, [data-flow-attached-asset]'
        );
        const lastChip = inlineChips.length > 0 ? inlineChips[inlineChips.length - 1] : null;
        const outStr = lastChip && text && !text.startsWith(' ') ? ` ${text}` : text;

        targetP.dispatchEvent(
          new InputEvent('beforeinput', {
            bubbles: true,
            cancelable: true,
            composed: true,
            inputType: outStr ? 'insertText' : 'deleteContentBackward',
            data: outStr || null,
          })
        );

        let caretNode = null;
        if (lastChip) {
          let chipRoot = lastChip;
          while (
            chipRoot.parentElement &&
            chipRoot.parentElement !== editorEl &&
            chipRoot.parentElement !== targetP
          ) {
            chipRoot = chipRoot.parentElement;
          }
          while (chipRoot.nextSibling) {
            chipRoot.nextSibling.remove();
          }
          if (outStr) {
            caretNode = document.createTextNode(outStr);
            chipRoot.parentNode.appendChild(caretNode);
          }
        } else if (outStr) {
          caretNode = document.createTextNode(outStr);
          targetP.replaceChildren(caretNode);
        } else {
          targetP.replaceChildren(document.createElement('br'));
        }

        if (caretNode) {
          try {
            const sel = window.getSelection?.();
            if (sel) {
              const r = document.createRange();
              r.setStart(caretNode, caretNode.nodeValue.length);
              r.collapse(true);
              sel.removeAllRanges();
              sel.addRange(r);
              document.dispatchEvent(new Event('selectionchange'));
            }
          } catch {
            // ignore selection error
          }
        }

        targetP.dispatchEvent(
          new InputEvent('input', {
            bubbles: true,
            composed: true,
            inputType: outStr ? 'insertText' : 'deleteContentBackward',
            data: outStr || null,
          })
        );

        // Give ProseMirror's MutationObserver + DOMObserver.flush() time to commit into EditorState.doc
        // while .ProseMirror-focused is active!
        await new Promise((r) => setTimeout(r, 95));
        const pmFocused = Boolean(editorEl.classList?.contains('ProseMirror-focused'));
        return {
          ok: true,
          method: pmFocused ? 'main_focused_dom' : 'main_unfocused_dom',
          insertStart: lastChip ? 2 : 1,
          docTextLen: (editorEl.textContent || '').length,
        };
      }

      return { ok: false, reason: 'unknown_op' };
    }

    if (typeof view.focus === 'function') {
      view.focus();
    } else if (typeof editorEl.focus === 'function') {
      editorEl.focus();
    }
    const { state } = view;
    const TextSelectionCtor = state.selection?.constructor;

    if (op === 'trigger_slash') {
      let tr = state.tr;
      if (state.doc.content.size > 2) {
        tr = tr.delete(1, state.doc.content.size - 1);
      }
      if (TextSelectionCtor?.create) {
        try {
          tr = tr.setSelection(TextSelectionCtor.create(tr.doc, 1));
        } catch {
          // keep default selection
        }
      }
      view.dispatch(tr);

      const rawSlash = text && text.startsWith('/') ? text : `/${text || ''}`;
      const suffix = rawSlash.slice(1);

      const insertViaPm = (chunk) => {
        if (!chunk) return;
        const pos = Math.max(1, view.state.doc.content.size - 1);
        let handled = false;
        if (typeof view.someProp === 'function') {
          handled = Boolean(
            view.someProp('handleTextInput', (fn) => fn(view, pos, pos, chunk))
          );
        }
        if (!handled) {
          const curState = view.state;
          let nextTr = curState.tr.insertText(chunk, pos, pos);
          if (TextSelectionCtor?.create) {
            try {
              nextTr = nextTr.setSelection(
                TextSelectionCtor.create(nextTr.doc, pos + chunk.length)
              );
            } catch {
              // keep default selection
            }
          }
          view.dispatch(nextTr);
        }
      };

      insertViaPm('/');
      if (suffix) {
        insertViaPm(suffix);
      }
      return { ok: true, method: 'pm_view', docText: view.state.doc.textContent };
    }

    if (op === 'confirm_slash') {
      const enterDown = new KeyboardEvent('keydown', {
        key: 'Enter',
        code: 'Enter',
        keyCode: 13,
        which: 13,
        bubbles: true,
        cancelable: true,
      });
      let handled = false;
      if (typeof view.someProp === 'function') {
        handled = Boolean(view.someProp('handleKeyDown', (fn) => fn(view, enterDown)));
      }
      if (!handled) {
        editorEl.dispatchEvent(enterDown);
      }
      editorEl.dispatchEvent(
        new KeyboardEvent('keyup', {
          key: 'Enter',
          code: 'Enter',
          keyCode: 13,
          which: 13,
          bubbles: true,
          cancelable: true,
        })
      );
      return { ok: true, method: 'pm_view', handled, docText: view.state.doc.textContent };
    }

    if (op === 'set_prompt') {
      const firstBlock = state.doc.firstChild;
      let insertStart = 1;
      if (firstBlock && firstBlock.childCount > 0) {
        let posCursor = 1;
        for (let i = 0; i < firstBlock.childCount; i += 1) {
          const child = firstBlock.child(i);
          if (!child.isText) {
            posCursor += child.nodeSize;
            insertStart = posCursor;
          } else {
            break;
          }
        }
      }
      const deleteEnd = Math.max(insertStart, state.doc.content.size - 1);
      const paddedText = insertStart > 1 && text && !text.startsWith(' ') ? ` ${text}` : text;
      let tr = state.tr.insertText(paddedText, insertStart, deleteEnd);
      if (TextSelectionCtor?.create) {
        try {
          const endPos = Math.min(tr.doc.content.size - 1, insertStart + paddedText.length);
          tr = tr.setSelection(TextSelectionCtor.create(tr.doc, endPos));
        } catch {
          // keep default selection
        }
      }
      view.dispatch(tr);
      editorEl.dispatchEvent(
        new InputEvent('input', {
          bubbles: true,
          composed: true,
          inputType: 'insertText',
          data: paddedText,
        })
      );
      return { ok: true, method: 'pm_view', insertStart, docTextLen: view.state.doc.textContent.length };
    }

    return { ok: false, reason: 'unknown_op' };
  } catch (err) {
    return { ok: false, reason: err instanceof Error ? err.message : 'pm_exception' };
  }
}

  if (chrome.runtime.onMessage) {
    chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
      const type = message?.type;
      const expectedRole =
        type === 'FLOW_CONTENT_TELEMETRY' ||
        type === 'FLOW_CONTENT_SLEEP' ||
        type === 'FLOW_PROSEMIRROR_OP'
          ? 'flow_content'
          : POPUP_MESSAGE_TYPES.has(type)
            ? 'popup'
            : null;

      if (expectedRole) {
        if (!isTrustedExtensionSender(sender, expectedRole)) {
          sendResponse({
            ok: false,
            code: 'FORBIDDEN_SENDER',
            error: 'Untrusted message sender context.',
          });
          return false;
        }
      } else if (
        !isTrustedExtensionSender(sender, 'popup') &&
        !isTrustedExtensionSender(sender, 'flow_content')
      ) {
        sendResponse({
          ok: false,
          code: 'FORBIDDEN_SENDER',
          error: 'Untrusted message sender context.',
        });
        return false;
      }

      (async () => {
        try {
          if (type === 'FLOW_CONTENT_SLEEP') {
            const delayMs = Math.max(0, Math.min(5_000, Math.floor(Number(message?.ms) || 0)));
            await new Promise((resolve) => setTimeout(resolve, delayMs));
            sendResponse({ ok: true });
            return;
          }

          if (type === 'FLOW_PROSEMIRROR_OP') {
            const tabId = sender?.tab?.id;
            const allowedOps = new Set([
              'trigger_slash',
              'confirm_slash',
              'set_prompt',
              'submit_composer',
              'inspect_composer',
            ]);
            const op = allowedOps.has(message?.op) ? message.op : 'set_prompt';
            const text = String(message?.text ?? '').slice(0, 4500);
            if (!tabId || !chrome.scripting?.executeScript) {
              sendResponse({ ok: false, reason: 'scripting_unavailable' });
              return;
            }
            const results = await chrome.scripting.executeScript({
              target: { tabId },
              world: 'MAIN',
              func: executeProseMirrorMainWorldOp,
              args: [op, text],
            });
            sendResponse(results?.[0]?.result || { ok: false, reason: 'empty_result' });
            return;
          }

          if (type === 'FLOW_CONTENT_TELEMETRY') {
            await ensureRelayWebSocket();
            const targetTab = await resolveTargetFlowTab();
            const isFromPinnedTab =
              !targetTab || typeof sender?.tab?.id !== 'number' || sender.tab.id === targetTab.id;
            const telemetry = await refreshAndPublishTelemetry(
              isFromPinnedTab ? message.status || null : null
            );
            sendResponse({ ok: true, telemetry });
            return;
          }

          if (type === 'GET_POPUP_STATE') {
            await chrome.alarms.create(HEARTBEAT_ALARM, { periodInMinutes: 0.5 });
            const wsEnsure = await ensureRelayWebSocket();
            const [config, telemetry, liveSessions, tabPin, sessionStore] = await Promise.all([
              getConfig(),
              refreshAndPublishTelemetry(),
              listScopedSessionTokens(),
              getFlowTabPinSummary(),
              chrome.storage.session.get([
                'wsConnectionMeta',
                'checkpointQueue',
                'activeSessionMeta',
                'activeSessionsCache',
                'activeJitter',
              ]),
            ]);
            const liveWsState =
              activeSocket?.readyState === WebSocket.OPEN
                ? 'connected'
                : activeSocket?.readyState === WebSocket.CONNECTING
                  ? 'connecting'
                  : wsEnsure.state || sessionStore.wsConnectionMeta?.state || 'disconnected';

            const cachedMulti = Array.isArray(sessionStore.activeSessionsCache)
              ? sessionStore.activeSessionsCache
              : null;
            const fallbackSingle = sessionStore.activeSessionMeta
              ? [
                  {
                    sessionId: sessionStore.activeSessionMeta.sessionId || '',
                    tokenPreview: sessionStore.activeSessionMeta.tokenPreview || 'fbm_sess_...',
                    spentCredits: sessionStore.activeSessionMeta.spent || 0,
                    maxCredits: sessionStore.activeSessionMeta.maxSessionCredits || 0,
                    createdAt: sessionStore.activeSessionMeta.mintedAt || null,
                    expiresAt: sessionStore.activeSessionMeta.expiresAt || null,
                    unexpiring: Boolean(sessionStore.activeSessionMeta.unexpiring),
                    ttlSec: sessionStore.activeSessionMeta.ttlSec || 0,
                  },
                ]
              : [];
            const activeSessions =
              liveSessions ??
              (cachedMulti && cachedMulti.length > 0 ? cachedMulti : fallbackSingle);

            sendResponse({
              ok: true,
              swBuild: SW_BUILD,
              config: {
                ...config,
                hasAdminSecret: Boolean(config.adminSecret),
                adminSecret: '', // Never echo stored admin secret back to UI DOM
              },
              telemetry,
              tabPin,
              wsConnectionMeta: {
                ...(sessionStore.wsConnectionMeta || {}),
                state: liveWsState,
              },
              checkpointQueue: sessionStore.checkpointQueue || [],
              activeSessionMeta: sessionStore.activeSessionMeta || null,
              activeSessions,
              activeJitter: sessionStore.activeJitter || null,
            });
            return;
          }

          if (type === 'SAVE_POPUP_CONFIG') {
            const current = await getConfig();
            const incoming = message.config || {};
            const endpoints = normalizeRelayEndpoints(incoming.relayUrl);
            if (!endpoints) {
              sendResponse({
                ok: false,
                error: 'Relay URL must be a valid https:// origin (or http://127.0.0.1 for local dev).',
              });
              return;
            }

            const nextSecret =
              typeof incoming.adminSecret === 'string' && incoming.adminSecret.trim().length > 0
                ? incoming.adminSecret.trim()
                : current.adminSecret;

            if (!nextSecret || nextSecret.length < 16) {
              sendResponse({
                ok: false,
                error: 'Admin Pairing Secret must be at least 16 characters.',
              });
              return;
            }

            const updatedConfig = {
              relayUrl: endpoints.httpBase,
              adminSecret: nextSecret,
              accountAliasOverride: String(incoming.accountAliasOverride || '')
                .replace(/[^A-Za-z0-9_-]/g, '')
                .slice(0, 24),
              autonomyMode: incoming.autonomyMode === 'auto' ? 'auto' : 'checkpoint',
              dailyCreditLimit: Math.max(
                0,
                Math.min(10_000, Math.floor(Number(incoming.dailyCreditLimit) || 500))
              ),
              defaultSessionMaxCredits: Math.max(
                0,
                Math.min(5_000, Math.floor(Number(incoming.defaultSessionMaxCredits) || 150))
              ),
              defaultSessionTtlSec: DEFAULT_SESSION_TTL_SEC,
            };

            await chrome.storage.local.set({ flowbeamConfig: updatedConfig });
            await ensureRelayWebSocket(true);
            const telemetry = await refreshAndPublishTelemetry();
            sendResponse({ ok: true, telemetry });
            return;
          }

          if (type === 'SET_AUTONOMY_MODE') {
            const current = await getConfig();
            const autonomyMode = message.autonomyMode === 'auto' ? 'auto' : 'checkpoint';
            await chrome.storage.local.set({
              flowbeamConfig: { ...current, autonomyMode },
            });
            const telemetry = await refreshAndPublishTelemetry();
            sendResponse({ ok: true, autonomyMode, telemetry });
            return;
          }

          if (type === 'MINT_SESSION_TOKEN') {
            const minted = await mintScopedSessionToken({
              maxSessionCredits: message.maxSessionCredits,
              ttlSec: message.ttlSec,
            });
            sendResponse(minted);
            return;
          }

          if (type === 'REVOKE_SINGLE_SESSION') {
            const revoked = await revokeSingleSessionToken(message.sessionId);
            sendResponse(revoked);
            return;
          }

          if (type === 'REVOKE_SESSION_TOKENS') {
            const revoked = await revokeScopedSessionTokens();
            sendResponse(revoked);
            return;
          }

          if (type === 'RESOLVE_CHECKPOINT') {
            const jobId = String(message.jobId || '');
            const approved = Boolean(message.approved);
            const entry = checkpointResolvers.get(jobId);
            if (entry) {
              await entry.resolve({
                approved,
                reason: approved ? '' : 'Rejected by user in FlowBeam popup.',
              });
            } else {
              await removeCheckpointItem(jobId);
            }
            sendResponse({ ok: true });
            return;
          }

          if (type === 'RESET_CIRCUIT_BREAKER') {
            const { safety, telemetry } = await resetCircuitBreaker();
            sendResponse({ ok: true, safety, telemetry });
            return;
          }

          if (type === 'PIN_ACTIVE_FLOW_TAB') {
            const pinned = await pinActiveFlowTab();
            sendResponse(pinned);
            return;
          }

          sendResponse({ ok: false, error: `Unknown message type "${String(type)}".` });
        } catch (err) {
          sendResponse({
            ok: false,
            error: err instanceof Error ? err.message : 'Service worker message handler failed.',
          });
        }
      })();

      return true;
    });
  }
}
