/**
 * FlowBeam MV3 Popup Controller.
 *
 * Implements:
 *  - Accessible `:user-invalid` <-> `aria-invalid` & dynamic `aria-describedby` synchronization
 *    with a single polite live-region announcer + `WeakMap` fallback.
 *  - Live Flow account/credit/burst/strike telemetry display.
 *  - Checkpoint vs Full-Auto autonomy mode control & Checkpoint approval actions.
 *  - 1-click 4-hour scoped session token (`fbm_sess_...`) minting + clipboard copy.
 */

// ============================================================================
// Accessible Form Validation (:user-invalid <-> aria-invalid + aria-describedby)
// ============================================================================

const linkError = (el, shown) => {
  const errorId = el.dataset?.error;
  if (!errorId) return;
  const ids = (el.getAttribute('aria-describedby') || '')
    .split(/\s+/)
    .filter((id) => id && id !== errorId);
  if (shown) ids.push(errorId);
  if (ids.length) el.setAttribute('aria-describedby', ids.join(' '));
  else el.removeAttribute('aria-describedby');
};

const announcer = document.createElement('div');
announcer.setAttribute('aria-live', 'polite');
announcer.classList.add('visually-hidden');
document.body.append(announcer);
let announceTimer;
let announcedField;

const spokenText = (node) => {
  const copy = node.cloneNode(true);
  copy.querySelectorAll('[aria-hidden="true"]').forEach((n) => n.remove());
  copy
    .querySelectorAll('[role="img"][aria-label]')
    .forEach((n) => n.replaceWith(`${n.getAttribute('aria-label')}: `));
  return copy.textContent.replace(/\s+/g, ' ').trim();
};

const announceError = (el) => {
  const error = document.getElementById(el.dataset.error);
  if (!error) return;
  const label = el.labels?.[0] ? `${spokenText(el.labels[0])}: ` : '';
  clearTimeout(announceTimer);
  announcer.textContent = '';
  announcedField = el;
  announceTimer = setTimeout(() => {
    announcer.textContent = label + spokenText(error);
  }, 500);
};

const flagged = new WeakSet();
const announced = new WeakSet();
const supportsUserInvalid = CSS.supports('selector(:user-invalid)');
const fallbackDirty = new WeakMap();

const isElementUserInvalid = (el) => {
  if (supportsUserInvalid) {
    return el.matches(':user-invalid');
  }
  const st = fallbackDirty.get(el);
  return Boolean(st && st.hasInteracted && st.hasBlurred && !el.validity.valid);
};

const syncAria = (el, announce = false) => {
  if (!el || !el.matches?.('input, select, textarea')) return;
  const invalid = isElementUserInvalid(el);
  if (!supportsUserInvalid) {
    el.classList.toggle('user-invalid-fallback', invalid);
    const st = fallbackDirty.get(el);
    el.classList.toggle(
      'user-valid-fallback',
      Boolean(st && st.hasInteracted && st.hasBlurred && el.validity.valid)
    );
  }

  if (invalid) {
    if (announce && !announced.has(el)) {
      announceError(el);
      announced.add(el);
    }
    el.setAttribute('aria-invalid', 'true');
    linkError(el, true);
    flagged.add(el);
  } else if (flagged.has(el) || el.getAttribute('aria-invalid') !== 'true') {
    el.setAttribute('aria-invalid', 'false');
    linkError(el, false);
    flagged.delete(el);
    announced.delete(el);
    if (announcedField === el) {
      clearTimeout(announceTimer);
      announcer.textContent = '';
    }
  }
};

document.querySelectorAll('input, select, textarea').forEach((el) => syncAria(el));

document.addEventListener(
  'blur',
  (e) => {
    if (!supportsUserInvalid && e.target?.matches?.('input, select, textarea')) {
      const st = fallbackDirty.get(e.target) || { hasInteracted: false, hasBlurred: false };
      st.hasBlurred = true;
      fallbackDirty.set(e.target, st);
    }
    syncAria(e.target, true);
  },
  true
);

document.addEventListener('input', (e) => {
  if (!supportsUserInvalid && e.target?.matches?.('input, select, textarea')) {
    const st = fallbackDirty.get(e.target) || { hasInteracted: false, hasBlurred: false };
    st.hasInteracted = true;
    fallbackDirty.set(e.target, st);
  }
  if (e.target?.hasAttribute?.('aria-invalid')) syncAria(e.target);
});

document.addEventListener('change', (e) => syncAria(e.target, true), true);

document.addEventListener(
  'invalid',
  (e) => {
    if (!supportsUserInvalid && e.target?.matches?.('input, select, textarea')) {
      fallbackDirty.set(e.target, { hasInteracted: true, hasBlurred: true });
    }
    announced.add(e.target);
    syncAria(e.target);
  },
  true
);

document.addEventListener(
  'reset',
  (e) => {
    setTimeout(() => {
      for (const el of e.target.elements || []) {
        fallbackDirty.delete(el);
        syncAria(el);
      }
    });
  },
  true
);

// ============================================================================
// FlowBeam Popup State & Controls
// ============================================================================

const POPUP_BUILD = '0.1.19';

const els = {
  swUpdateBanner: document.getElementById('sw-update-banner'),
  reloadSwBtn: document.getElementById('reload-sw-btn'),
  tabStatusPill: document.getElementById('tab-status-pill'),
  wsBadge: document.getElementById('ws-badge'),
  metricAccount: document.getElementById('metric-account'),
  metricCredits: document.getElementById('metric-credits'),
  metricAiCredits: document.getElementById('metric-ai-credits'),
  metricDaily: document.getElementById('metric-daily'),
  metricHealth: document.getElementById('metric-health'),
  tabPinBar: document.getElementById('tab-pin-bar'),
  tabPinLabel: document.getElementById('tab-pin-label'),
  pinActiveTabBtn: document.getElementById('pin-active-tab-btn'),
  circuitBanner: document.getElementById('circuit-banner'),
  circuitReason: document.getElementById('circuit-reason'),
  resetCircuitBtn: document.getElementById('reset-circuit-btn'),
  telemetryFeedback: document.getElementById('telemetry-feedback'),
  checkpointCard: document.getElementById('checkpoint-card'),
  checkpointCount: document.getElementById('checkpoint-count'),
  checkpointList: document.getElementById('checkpoint-list'),
  modeCheckpointBtn: document.getElementById('mode-checkpoint-btn'),
  modeAutoBtn: document.getElementById('mode-auto-btn'),
  sessionTtlBadge: document.getElementById('session-ttl-badge'),
  mintTokenForm: document.getElementById('mint-token-form'),
  sessionTtlPreset: document.getElementById('session-ttl-preset'),
  customTtlField: document.getElementById('custom-ttl-field'),
  customTtlValue: document.getElementById('custom-ttl-value'),
  customTtlUnit: document.getElementById('custom-ttl-unit'),
  customTtlError: document.getElementById('custom-ttl-error'),
  sessionCapInput: document.getElementById('session-cap-input'),
  mintTokenBtn: document.getElementById('mint-token-btn'),
  copyTokenBtn: document.getElementById('copy-token-btn'),
  revokeTokenBtn: document.getElementById('revoke-token-btn'),
  activeSessionsPanel: document.getElementById('active-sessions-panel'),
  activeSessionsList: document.getElementById('active-sessions-list'),
  mintFeedback: document.getElementById('mint-feedback'),
  relayConfigForm: document.getElementById('relay-config-form'),
  relayUrlInput: document.getElementById('relay-url-input'),
  adminSecretInput: document.getElementById('admin-secret-input'),
  dailyLimitInput: document.getElementById('daily-limit-input'),
  configStatusMsg: document.getElementById('config-status-msg'),
};

let lastMintedRawToken = '';
let telemetryFeedbackTimer = null;

const MAX_CUSTOM_TTL_SEC = 31_536_000; // 365 days
const CUSTOM_UNIT_LIMITS = Object.freeze({
  minutes: { multiplierSec: 60, max: 525_600, label: 'minutes (1–525600)' },
  hours: { multiplierSec: 3_600, max: 8_760, label: 'hours (1–8760)' },
  days: { multiplierSec: 86_400, max: 365, label: 'days (1–365)' },
});

const PRESET_BUTTON_LABELS = Object.freeze({
  '3600': 'Mint 1h Agent Token',
  '14400': 'Mint 4h Agent Token',
  '43200': 'Mint 12h Agent Token',
  '0': 'Mint No-Expiry Token',
  custom: 'Mint Custom Token',
});

function formatDurationShort(ttlSec, unexpiring = false) {
  if (unexpiring || ttlSec === 0) return 'no expiry';
  if (ttlSec % 86_400 === 0) return `${ttlSec / 86_400}d TTL`;
  if (ttlSec % 3_600 === 0) return `${ttlSec / 3_600}h TTL`;
  if (ttlSec >= 3_600) {
    const h = Math.floor(ttlSec / 3_600);
    const m = Math.round((ttlSec % 3_600) / 60);
    return m > 0 ? `${h}h ${m}m TTL` : `${h}h TTL`;
  }
  return `${Math.max(1, Math.round(ttlSec / 60))}m TTL`;
}

function formatRemainingWindow(expiresAtIso) {
  const msLeft = Date.parse(expiresAtIso) - Date.now();
  if (!Number.isFinite(msLeft) || msLeft <= 0) return null;
  const totalMins = Math.max(1, Math.round(msLeft / 60_000));
  if (totalMins >= 1_440) {
    const d = Math.floor(totalMins / 1_440);
    const h = Math.floor((totalMins % 1_440) / 60);
    return h > 0 ? `${d}d ${h}h left` : `${d}d left`;
  }
  if (totalMins >= 60) {
    const h = Math.floor(totalMins / 60);
    const m = totalMins % 60;
    return m > 0 ? `${h}h ${m}m left` : `${h}h left`;
  }
  return `${totalMins}m left`;
}

function syncCustomDurationControls() {
  if (!els.sessionTtlPreset) return;
  const preset = els.sessionTtlPreset.value;
  const isCustom = preset === 'custom';

  if (els.customTtlField && els.customTtlValue && els.customTtlUnit) {
    els.customTtlField.hidden = !isCustom;
    els.customTtlValue.disabled = !isCustom;
    els.customTtlValue.required = isCustom;
    els.customTtlUnit.disabled = !isCustom;

    const unitCfg = CUSTOM_UNIT_LIMITS[els.customTtlUnit.value] || CUSTOM_UNIT_LIMITS.hours;
    els.customTtlValue.max = String(unitCfg.max);
    if (els.customTtlError) {
      els.customTtlError.replaceChildren();
      const icon = document.createElement('span');
      icon.setAttribute('role', 'img');
      icon.setAttribute('aria-label', 'Error');
      icon.textContent = '!';
      els.customTtlError.append(icon, ` Enter whole ${unitCfg.label}.`);
    }
    if (!isCustom) {
      els.customTtlValue.setCustomValidity('');
      syncAria(els.customTtlValue, false);
    }
  }

  if (els.mintTokenBtn && !els.mintTokenBtn.disabled) {
    els.mintTokenBtn.textContent = PRESET_BUTTON_LABELS[preset] || 'Mint Agent Token';
  }
}

function resolveSelectedTtlSec() {
  const preset = els.sessionTtlPreset?.value || '14400';
  if (preset !== 'custom') {
    const parsed = Number.parseInt(preset, 10);
    return Number.isInteger(parsed) && parsed >= 0 ? parsed : 14_400;
  }
  const unitCfg = CUSTOM_UNIT_LIMITS[els.customTtlUnit?.value] || CUSTOM_UNIT_LIMITS.hours;
  const rawVal = Number.parseInt(els.customTtlValue?.value || '', 10);
  if (!Number.isInteger(rawVal) || rawVal < 1 || rawVal > unitCfg.max) {
    return null;
  }
  return Math.min(MAX_CUSTOM_TTL_SEC, rawVal * unitCfg.multiplierSec);
}

const TAB_STATE_LABELS = Object.freeze({
  connected: 'Flow Connected',
  offline: 'No Flow Tab',
  login_required: 'Sign-In Needed',
  captcha_paused: 'Challenge Paused',
  circuit_open: 'Circuit Open',
});

function renderAutonomyMode(mode) {
  const isAuto = mode === 'auto';
  els.modeCheckpointBtn.setAttribute('aria-checked', isAuto ? 'false' : 'true');
  els.modeAutoBtn.setAttribute('aria-checked', isAuto ? 'true' : 'false');
}

function renderCheckpoints(queue = []) {
  if (!Array.isArray(queue) || queue.length === 0) {
    els.checkpointCard.hidden = true;
    els.checkpointList.replaceChildren();
    return;
  }

  els.checkpointCard.hidden = false;
  els.checkpointCount.textContent = `${queue.length} pending`;
  const nodes = queue.map((item) => {
    const wrapper = document.createElement('div');
    wrapper.className = 'checkpoint-item';

    const meta = document.createElement('div');
    meta.className = 'checkpoint-meta';
    meta.textContent = `${item.intent.action} · ${item.intent.model || item.intent.mediaType} · ${item.quotedCredits} cr`;

    const prompt = document.createElement('div');
    prompt.className = 'checkpoint-prompt';
    prompt.textContent = item.intent.promptPreview || 'Pending remote request';

    const actions = document.createElement('div');
    actions.className = 'row-actions';

    const approveBtn = document.createElement('button');
    approveBtn.type = 'button';
    approveBtn.className = 'btn btn-primary btn-compact';
    approveBtn.textContent = `Approve (${item.quotedCredits} cr)`;
    approveBtn.addEventListener('click', () => resolveCheckpoint(item.jobId, true));

    const rejectBtn = document.createElement('button');
    rejectBtn.type = 'button';
    rejectBtn.className = 'btn btn-secondary btn-compact';
    rejectBtn.textContent = 'Reject';
    rejectBtn.addEventListener('click', () => resolveCheckpoint(item.jobId, false));

    actions.append(approveBtn, rejectBtn);
    wrapper.append(meta, prompt, actions);
    return wrapper;
  });

  els.checkpointList.replaceChildren(...nodes);
}

function renderActiveSessions(sessions = []) {
  if (!els.activeSessionsPanel || !els.activeSessionsList) return;

  const liveList = Array.isArray(sessions)
    ? sessions.filter((item) => {
        if (!item) return false;
        if (item.unexpiring || !item.expiresAt) return true;
        return Boolean(formatRemainingWindow(item.expiresAt));
      })
    : [];

  if (liveList.length === 0) {
    els.activeSessionsPanel.hidden = true;
    els.activeSessionsList.replaceChildren();
    els.sessionTtlBadge.textContent = 'No active tokens';
    if (els.revokeTokenBtn) els.revokeTokenBtn.hidden = true;
    return;
  }

  els.activeSessionsPanel.hidden = false;
  if (liveList.length === 1) {
    const only = liveList[0];
    const windowTxt =
      only.unexpiring || !only.expiresAt
        ? 'No expiry'
        : formatRemainingWindow(only.expiresAt) || 'Active';
    els.sessionTtlBadge.textContent = `1 active · ${windowTxt}`;
  } else {
    els.sessionTtlBadge.textContent = `${liveList.length} active tokens`;
  }

  if (els.revokeTokenBtn) {
    els.revokeTokenBtn.hidden = liveList.length < 2;
    els.revokeTokenBtn.textContent = `Revoke All (${liveList.length})`;
  }

  const rows = liveList.map((item) => {
    const li = document.createElement('li');
    li.className = 'session-row';

    const info = document.createElement('div');
    info.className = 'session-row-info';

    const tokenEl = document.createElement('span');
    tokenEl.className = 'session-row-token';
    tokenEl.textContent = item.tokenPreview || 'fbm_sess_...';

    const metaEl = document.createElement('span');
    metaEl.className = 'session-row-meta';
    const spent = Number(item.spentCredits) || 0;
    const max = Number(item.maxCredits) || 0;
    const expiryTxt =
      item.unexpiring || !item.expiresAt
        ? 'No expiry'
        : formatRemainingWindow(item.expiresAt) || 'Expiring';
    metaEl.textContent = `${spent.toLocaleString()} / ${max.toLocaleString()} cr · ${expiryTxt}`;

    info.append(tokenEl, metaEl);

    const revokeBtn = document.createElement('button');
    revokeBtn.type = 'button';
    revokeBtn.className = 'btn btn-secondary btn-compact';
    revokeBtn.textContent = 'Revoke';
    revokeBtn.setAttribute('aria-label', `Revoke token ${item.tokenPreview || item.sessionId}`);
    revokeBtn.addEventListener('click', async () => {
      revokeBtn.disabled = true;
      revokeBtn.textContent = 'Revoking…';
      try {
        const res = item.sessionId
          ? await chrome.runtime.sendMessage({
              type: 'REVOKE_SINGLE_SESSION',
              sessionId: item.sessionId,
            })
          : await chrome.runtime.sendMessage({ type: 'REVOKE_SESSION_TOKENS' });
        els.mintFeedback.hidden = false;
        els.mintFeedback.textContent = res?.ok
          ? `Revoked token ${item.tokenPreview || item.sessionId}.`
          : res?.error || 'Failed to revoke token.';
        await loadState();
      } finally {
        revokeBtn.disabled = false;
        revokeBtn.textContent = 'Revoke';
      }
    });

    li.append(info, revokeBtn);
    return li;
  });

  els.activeSessionsList.replaceChildren(...rows);
}

function renderPopupState(state) {
  const {
    swBuild,
    config,
    telemetry,
    tabPin,
    wsConnectionMeta,
    checkpointQueue,
    activeSessionMeta,
    activeSessions,
  } = state;

  if (els.swUpdateBanner) {
    els.swUpdateBanner.hidden = swBuild === POPUP_BUILD;
  }

  const tabState = telemetry?.health?.tabState || 'offline';
  els.tabStatusPill.dataset.state = tabState;
  els.tabStatusPill.textContent = TAB_STATE_LABELS[tabState] || 'Offline';

  const wsState = wsConnectionMeta?.state || 'disconnected';
  els.wsBadge.dataset.ws = wsState;
  els.wsBadge.textContent = `Relay: ${wsState.charAt(0).toUpperCase()}${wsState.slice(1)}`;

  els.metricAccount.textContent = `${telemetry?.accountAlias || 'FLOW-USER'} · ${telemetry?.planTier || 'UNKNOWN'}`;

  const rem = telemetry?.flowCredits?.remaining;
  const allow = telemetry?.flowCredits?.monthlyAllowance;
  const aiCr = telemetry?.flowCredits?.aiCredits;
  els.metricCredits.textContent =
    rem === null || rem === undefined
      ? tabState === 'connected'
        ? 'Active in Flow'
        : 'Open Flow tab'
      : allow
        ? `${rem.toLocaleString()} / ${allow.toLocaleString()}`
        : `${rem.toLocaleString()} cr`;

  if (els.metricAiCredits) {
    if (typeof aiCr === 'number' && aiCr > 0 && rem !== null && rem !== undefined) {
      els.metricAiCredits.textContent = `Excl. ${aiCr.toLocaleString()} AI cr`;
      els.metricAiCredits.hidden = false;
    } else {
      els.metricAiCredits.textContent = '';
      els.metricAiCredits.hidden = true;
    }
  }

  const dailySpent = telemetry?.dailyBudget?.spent ?? 0;
  const dailyLimit = telemetry?.dailyBudget?.limit ?? config?.dailyCreditLimit ?? 500;
  els.metricDaily.textContent = `${dailySpent} / ${dailyLimit} cr`;

  const burst = telemetry?.health?.burst10mCount ?? 0;
  const burstMax = telemetry?.health?.burst10mMax ?? 5;
  const strikes = telemetry?.health?.strikes403 ?? 0;
  const strikesMax = telemetry?.health?.maxStrikes403 ?? 2;
  els.metricHealth.textContent = `${burst}/${burstMax} · ${strikes}/${strikesMax}`;

  if (els.tabPinBar && els.tabPinLabel) {
    const flowCount = Number(tabPin?.flowTabCount) || 0;
    const pinnedId = tabPin?.pinnedTabId;
    if (flowCount > 1 && typeof pinnedId === 'number') {
      const kind = tabPin.pinnedIsProject ? 'Project Tab' : 'Flow Tab';
      els.tabPinLabel.textContent = `Pinned: ${kind} #${pinnedId} (${flowCount} Flow tabs)`;
      els.tabPinBar.hidden = false;
      if (els.pinActiveTabBtn) {
        els.pinActiveTabBtn.hidden = !(
          typeof tabPin.activeFlowTabId === 'number' && tabPin.activeFlowTabId !== pinnedId
        );
      }
    } else {
      els.tabPinBar.hidden = true;
      if (els.pinActiveTabBtn) els.pinActiveTabBtn.hidden = true;
    }
  }

  if (tabState === 'circuit_open' || tabState === 'captcha_paused') {
    els.circuitBanner.hidden = false;
    els.circuitReason.textContent =
      tabState === 'captcha_paused'
        ? 'Google Flow requested human verification. Complete it directly in the Flow tab, then reset.'
        : '2 consecutive HTTP 403 responses tripped the circuit breaker. Inspect Flow tab, then reset.';
  } else {
    els.circuitBanner.hidden = true;
  }

  renderAutonomyMode(config?.autonomyMode || 'checkpoint');
  renderCheckpoints(checkpointQueue);

  const sessionsToRender =
    Array.isArray(activeSessions) && activeSessions.length > 0
      ? activeSessions
      : activeSessionMeta
        ? [
            {
              sessionId: activeSessionMeta.sessionId || '',
              tokenPreview: activeSessionMeta.tokenPreview,
              spentCredits: activeSessionMeta.spent || 0,
              maxCredits: activeSessionMeta.maxSessionCredits || 0,
              expiresAt: activeSessionMeta.expiresAt,
              unexpiring: Boolean(activeSessionMeta.unexpiring),
              ttlSec: activeSessionMeta.ttlSec ?? 0,
            },
          ]
        : [];
  renderActiveSessions(sessionsToRender);

  if (config) {
    if (!els.relayUrlInput.value && config.relayUrl) {
      els.relayUrlInput.value = config.relayUrl;
    }
    if (config.hasAdminSecret) {
      els.adminSecretInput.placeholder = 'Saved (enter new secret to rotate)';
      els.adminSecretInput.required = false;
    } else {
      els.adminSecretInput.required = true;
    }
    els.dailyLimitInput.value = String(config.dailyCreditLimit ?? 500);
    if (!els.sessionCapInput.matches(':focus')) {
      els.sessionCapInput.value = String(config.defaultSessionMaxCredits ?? 150);
    }
  }
}

async function loadState() {
  const res = await chrome.runtime.sendMessage({ type: 'GET_POPUP_STATE' });
  if (res && res.ok) {
    renderPopupState(res);
  }
}

async function resolveCheckpoint(jobId, approved) {
  await chrome.runtime.sendMessage({ type: 'RESOLVE_CHECKPOINT', jobId, approved });
  await loadState();
}

els.modeCheckpointBtn.addEventListener('click', async () => {
  renderAutonomyMode('checkpoint');
  await chrome.runtime.sendMessage({ type: 'SET_AUTONOMY_MODE', autonomyMode: 'checkpoint' });
  await loadState();
});

els.modeAutoBtn.addEventListener('click', async () => {
  renderAutonomyMode('auto');
  await chrome.runtime.sendMessage({ type: 'SET_AUTONOMY_MODE', autonomyMode: 'auto' });
  await loadState();
});

function showTelemetryFeedback(message, tone = 'ok') {
  if (!els.telemetryFeedback) return;
  clearTimeout(telemetryFeedbackTimer);
  els.telemetryFeedback.dataset.tone = tone;
  els.telemetryFeedback.textContent = message;
  els.telemetryFeedback.hidden = false;
  telemetryFeedbackTimer = setTimeout(() => {
    els.telemetryFeedback.hidden = true;
    els.telemetryFeedback.textContent = '';
  }, 4_500);
}

els.pinActiveTabBtn?.addEventListener('click', async () => {
  els.pinActiveTabBtn.disabled = true;
  els.pinActiveTabBtn.textContent = 'Pinning…';
  try {
    const res = await chrome.runtime.sendMessage({ type: 'PIN_ACTIVE_FLOW_TAB' });
    await loadState();
    if (res?.ok) {
      showTelemetryFeedback(`Pinned Flow Tab #${res.pinnedTabId}.`, 'ok');
    } else {
      showTelemetryFeedback(res?.error || 'Could not pin active Flow tab.', 'warn');
    }
  } finally {
    els.pinActiveTabBtn.disabled = false;
    els.pinActiveTabBtn.textContent = 'Pin Active Tab';
  }
});

els.resetCircuitBtn.addEventListener('click', async () => {
  els.resetCircuitBtn.disabled = true;
  els.resetCircuitBtn.textContent = 'Resetting…';
  try {
    const res = await chrome.runtime.sendMessage({ type: 'RESET_CIRCUIT_BREAKER' });
    await loadState();
    const nextState = res?.telemetry?.health?.tabState || els.tabStatusPill.dataset.state;
    if (nextState === 'connected') {
      showTelemetryFeedback('Circuit reset — Flow Connected & ready.', 'ok');
    } else if (nextState === 'captcha_paused') {
      showTelemetryFeedback('Still paused: complete visible verification on Flow tab first.', 'warn');
    } else if (nextState === 'offline') {
      showTelemetryFeedback('Circuit reset — open https://flow.google.com/ in Chrome.', 'warn');
    } else {
      showTelemetryFeedback(`Circuit reset (${TAB_STATE_LABELS[nextState] || nextState}).`, 'ok');
    }
  } finally {
    els.resetCircuitBtn.disabled = false;
    els.resetCircuitBtn.textContent = 'Reset Circuit';
  }
});

els.relayConfigForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  if (!els.relayConfigForm.checkValidity()) {
    const firstInvalid = els.relayConfigForm.querySelector(':invalid');
    firstInvalid?.focus();
    return;
  }

  els.configStatusMsg.textContent = 'Saving...';
  const res = await chrome.runtime.sendMessage({
    type: 'SAVE_POPUP_CONFIG',
    config: {
      relayUrl: els.relayUrlInput.value.trim(),
      adminSecret: els.adminSecretInput.value.trim(),
      dailyCreditLimit: Number.parseInt(els.dailyLimitInput.value, 10),
      defaultSessionMaxCredits: Number.parseInt(els.sessionCapInput.value, 10) || 150,
      autonomyMode:
        els.modeAutoBtn.getAttribute('aria-checked') === 'true' ? 'auto' : 'checkpoint',
    },
  });

  if (!res || !res.ok) {
    els.configStatusMsg.textContent = res?.error || 'Failed to save configuration.';
    return;
  }

  els.adminSecretInput.value = '';
  els.configStatusMsg.textContent = 'Saved & connecting tunnel.';
  await loadState();
});

els.sessionTtlPreset?.addEventListener('change', syncCustomDurationControls);
els.customTtlUnit?.addEventListener('change', () => {
  syncCustomDurationControls();
  if (els.customTtlValue) syncAria(els.customTtlValue, true);
});

els.mintTokenForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  if (!els.mintTokenForm.checkValidity()) {
    const firstInvalid = els.mintTokenForm.querySelector(':invalid');
    firstInvalid?.focus();
    return;
  }

  const ttlSec = resolveSelectedTtlSec();
  if (ttlSec === null) {
    els.customTtlValue?.focus();
    return;
  }

  els.mintTokenBtn.disabled = true;
  els.mintFeedback.hidden = false;
  els.mintFeedback.textContent = `Minting scoped token (${formatDurationShort(ttlSec, ttlSec === 0)})...`;

  try {
    const maxSessionCredits = Number.parseInt(els.sessionCapInput.value, 10);
    const res = await chrome.runtime.sendMessage({
      type: 'MINT_SESSION_TOKEN',
      maxSessionCredits,
      ttlSec,
    });

    if (!res || !res.ok) {
      els.mintFeedback.textContent = res?.error || 'Minting failed. Verify Relay connection.';
      els.copyTokenBtn.hidden = true;
      return;
    }

    lastMintedRawToken = res.token;
    els.copyTokenBtn.hidden = false;

    let copied = false;
    try {
      await navigator.clipboard.writeText(lastMintedRawToken);
      copied = true;
    } catch {
      copied = false;
    }

    const ttlLabel = formatDurationShort(res.ttlSec, Boolean(res.unexpiring || res.ttlSec === 0));
    els.mintFeedback.textContent = copied
      ? `Copied to clipboard: ${res.token.slice(0, 14)}... (${res.maxSessionCredits} cr cap, ${ttlLabel})`
      : `Token: ${res.token}`;
    if (Array.isArray(res.activeSessions) && res.activeSessions.length > 0) {
      renderActiveSessions(res.activeSessions);
    }
    await loadState();
  } finally {
    els.mintTokenBtn.disabled = false;
    syncCustomDurationControls();
  }
});

els.copyTokenBtn.addEventListener('click', async () => {
  if (!lastMintedRawToken) return;
  await navigator.clipboard.writeText(lastMintedRawToken);
  els.copyTokenBtn.textContent = 'Copied!';
  setTimeout(() => {
    els.copyTokenBtn.textContent = 'Copy Token';
  }, 1_800);
});

els.revokeTokenBtn?.addEventListener('click', async () => {
  const prevLabel = els.revokeTokenBtn.textContent || 'Revoke All';
  els.revokeTokenBtn.disabled = true;
  els.revokeTokenBtn.textContent = 'Revoking…';
  try {
    const res = await chrome.runtime.sendMessage({ type: 'REVOKE_SESSION_TOKENS' });
    lastMintedRawToken = '';
    els.copyTokenBtn.hidden = true;
    els.mintFeedback.hidden = false;
    els.mintFeedback.textContent = res?.ok
      ? 'All active session tokens revoked on relay.'
      : res?.error || 'Failed to revoke session tokens.';
    await loadState();
  } finally {
    els.revokeTokenBtn.disabled = false;
    if (els.revokeTokenBtn.textContent === 'Revoking…') {
      els.revokeTokenBtn.textContent = prevLabel;
    }
  }
});

els.reloadSwBtn?.addEventListener('click', () => {
  els.reloadSwBtn.disabled = true;
  els.reloadSwBtn.textContent = 'Reloading…';
  chrome.runtime.reload();
});

syncCustomDurationControls();
loadState();
