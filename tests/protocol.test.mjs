import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import {
  ALLOWED_ASPECT_RATIOS,
  ALLOWED_EXPORT_TIERS,
  ALLOWED_INTENT_ACTIONS,
  ALLOWED_MEDIA_TYPES,
  DEFAULT_JITTER_RANGE_MS,
  MAX_BURST_10M,
  MAX_CONSECUTIVE_403_STRIKES,
  MAX_PROMPT_LENGTH,
  MAX_REFERENCE_ASSETS,
  PROTOCOL_VERSION,
  computeHumanJitterMs,
  generateSecureToken,
  sanitizeAccountTelemetry,
  sha256Hex,
  validateAgentIntent,
  verifySecretConstantTime,
} from '../src/protocol.mjs';
import {
  MAX_REFERENCE_ASSETS as EXT_MAX_REFERENCE_ASSETS,
  validateAgentIntent as validateExtensionIntent,
} from '../packages/extension/protocol.js';

describe('FlowBeam Shared Zero-Trust Protocol (src/protocol.mjs)', () => {
  describe('generateSecureToken', () => {
    it('mints 24-byte hex-encoded fbm_sess tokens by default', () => {
      const tokenA = generateSecureToken();
      const tokenB = generateSecureToken();
      assert.match(tokenA, /^fbm_sess_[0-9a-f]{48}$/);
      assert.match(tokenB, /^fbm_sess_[0-9a-f]{48}$/);
      assert.notEqual(tokenA, tokenB);
    });

    it('supports fbm_adm prefix and custom byte lengths', () => {
      const adminToken = generateSecureToken('fbm_adm', 32);
      assert.match(adminToken, /^fbm_adm_[0-9a-f]{64}$/);
    });

    it('rejects unsupported token prefixes', () => {
      assert.throws(() => generateSecureToken('bearer', 24), /Invalid token prefix/);
      assert.throws(() => generateSecureToken('', 24), /Invalid token prefix/);
    });
  });

  describe('sha256Hex', () => {
    it('computes deterministic lowercase SHA-256 digests matching NIST vectors', async () => {
      assert.equal(
        await sha256Hex(''),
        'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
      );
      assert.equal(
        await sha256Hex('abc'),
        'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
      );
    });

    it('coerces nullish input safely without throwing', async () => {
      assert.equal(
        await sha256Hex(null),
        'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
      );
    });
  });

  describe('verifySecretConstantTime', () => {
    it('returns true for identical non-empty secrets', async () => {
      const secret = generateSecureToken('fbm_adm', 24);
      assert.equal(await verifySecretConstantTime(secret, secret), true);
    });

    it('returns false for mismatched secrets of same or differing lengths', async () => {
      const secretA = generateSecureToken('fbm_sess', 24);
      const secretB = generateSecureToken('fbm_sess', 24);
      assert.equal(await verifySecretConstantTime(secretA, secretB), false);
      assert.equal(await verifySecretConstantTime('short-secret', 'longer-secret-value'), false);
    });

    it('rejects empty strings and non-string values cleanly', async () => {
      assert.equal(await verifySecretConstantTime('', ''), false);
      assert.equal(await verifySecretConstantTime('', 'expected'), false);
      assert.equal(await verifySecretConstantTime('provided', ''), false);
      assert.equal(await verifySecretConstantTime(null, 'expected'), false);
      assert.equal(await verifySecretConstantTime('provided', undefined), false);
      assert.equal(await verifySecretConstantTime(12345, '12345'), false);
    });
  });

  describe('sanitizeAccountTelemetry', () => {
    it('strips raw personal email addresses down to opaque ACCT-XXX aliases with zero PII leakage', () => {
      const syntheticEmail = ['alice', 'domain.tld'].join('@');
      const snapshot = sanitizeAccountTelemetry({
        accountAlias: `  ${syntheticEmail}  `,
        planTier: 'ultra',
        autonomyMode: 'auto',
        flowCredits: { remaining: 980.9, monthlyAllowance: 1200, lastJobDelta: -20 },
        sessionBudget: { spent: 40, limit: 200, ttlSec: 14320 },
        dailyBudget: { spent: 140, limit: 400 },
        modelsLive: {
          'Veo 3.1 - Fast': 20,
          'Nano Banana 2.1 [Lower Priority]': 0,
          'Bad<script>Model': 15,
          InvalidNegative: -5,
        },
        health: {
          tabState: 'connected',
          burst10mCount: 2,
          strikes403: 1,
        },
      });

      assert.equal(snapshot.protocolVersion, PROTOCOL_VERSION);
      assert.equal(snapshot.accountAlias, 'ACCT-ALI');
      const serialized = JSON.stringify(snapshot);
      assert.equal(serialized.includes('@'), false);
      assert.equal(serialized.includes('domain.tld'), false);
      assert.equal(serialized.includes('alice'), false);

      assert.equal(snapshot.planTier, 'ULTRA');
      assert.equal(snapshot.autonomyMode, 'auto');
      assert.deepEqual(snapshot.flowCredits, {
        remaining: 980,
        monthlyAllowance: 1200,
        lastJobDelta: -20,
      });
      assert.deepEqual(snapshot.sessionBudget, { spent: 40, limit: 200, ttlSec: 14320 });
      assert.deepEqual(snapshot.dailyBudget, { spent: 140, limit: 400 });
      assert.equal(snapshot.modelsLive['Veo 3.1 - Fast'], 20);
      assert.equal(snapshot.modelsLive['Nano Banana 2.1 [Lower Priority]'], 0);
      assert.equal(snapshot.modelsLive['BadscriptModel'], 15);
      assert.equal(Object.hasOwn(snapshot.modelsLive, 'InvalidNegative'), false);
      assert.deepEqual(snapshot.health, {
        tabState: 'connected',
        burst10mCount: 2,
        burst10mMax: MAX_BURST_10M,
        strikes403: 1,
        maxStrikes403: MAX_CONSECUTIVE_403_STRIKES,
      });
    });

    it('applies safe defaults when telemetry fields are missing or malformed', () => {
      const snapshot = sanitizeAccountTelemetry({
        accountAlias: '$$$!!!',
        planTier: 'enterprise-unknown',
        autonomyMode: 'unattended-rogue',
        flowCredits: { remaining: -10, monthlyAllowance: 'NaN', lastJobDelta: 'bad' },
        modelsLive: ['not-an-object'],
        health: { tabState: 'hacked', burst10mCount: -4, strikes403: null },
      });

      assert.equal(snapshot.accountAlias, 'FLOW-USER');
      assert.equal(snapshot.planTier, 'UNKNOWN');
      assert.equal(snapshot.autonomyMode, 'checkpoint');
      assert.deepEqual(snapshot.flowCredits, {
        remaining: null,
        monthlyAllowance: null,
        lastJobDelta: 0,
      });
      assert.deepEqual(snapshot.modelsLive, {});
      assert.equal(snapshot.health.tabState, 'offline');
      assert.equal(snapshot.health.burst10mCount, 0);
      assert.equal(snapshot.health.strikes403, 0);
    });

    it('preserves separated Google One AI Credits without inflating dedicated Flow Credits', () => {
      const snapshot = sanitizeAccountTelemetry({
        accountAlias: 'ACCT-VIC',
        planTier: 'ultra',
        autonomyMode: 'auto',
        flowCredits: {
          remaining: 25050,
          monthlyAllowance: null,
          aiCredits: 1075,
          lastJobDelta: 0,
        },
        health: { tabState: 'connected' },
      });

      assert.equal(snapshot.planTier, 'ULTRA');
      assert.deepEqual(snapshot.flowCredits, {
        remaining: 25050,
        monthlyAllowance: null,
        aiCredits: 1075,
        lastJobDelta: 0,
      });

      const plusSnapshot = sanitizeAccountTelemetry({
        accountAlias: 'ACCT-PLS',
        planTier: 'plus',
        flowCredits: { remaining: 250, monthlyAllowance: null },
        sessionBudget: { spent: 10, limit: 200, ttlSec: 0, unexpiring: true },
      });
      assert.equal(plusSnapshot.planTier, 'PLUS');
      assert.equal(Object.hasOwn(plusSnapshot.flowCredits, 'aiCredits'), false);
      assert.deepEqual(plusSnapshot.sessionBudget, {
        spent: 10,
        limit: 200,
        ttlSec: 0,
        unexpiring: true,
      });
    });
  });

  describe('validateAgentIntent', () => {
    it('exports expected frozen protocol constants', () => {
      assert.equal(ALLOWED_INTENT_ACTIONS.length, 5);
      assert.deepEqual(ALLOWED_MEDIA_TYPES, ['image', 'video']);
      assert.equal(ALLOWED_EXPORT_TIERS.includes('1080p_upscaled'), true);
      assert.equal(ALLOWED_ASPECT_RATIOS.includes('9:16'), true);
    });

    it('rejects non-object payloads and unknown actions', () => {
      assert.equal(validateAgentIntent(null).ok, false);
      assert.equal(validateAgentIntent(['flow_status']).ok, false);
      assert.equal(validateAgentIntent('flow_status').ok, false);
      const unknown = validateAgentIntent({ action: 'flow_execute_arbitrary_js' });
      assert.equal(unknown.ok, false);
      assert.match(unknown.error, /Unsupported intent action/);
    });

    it('rejects all forbidden code/DOM/cookie/URL smuggling fields even on valid actions', () => {
      const forbiddenKeys = ['script', 'eval', 'code', 'selector', 'xpath', 'cookies', 'url'];
      for (const key of forbiddenKeys) {
        const res = validateAgentIntent({
          action: 'flow_status',
          [key]: 'smuggled-payload',
        });
        assert.equal(res.ok, false, `Expected forbidden field "${key}" to be rejected`);
        assert.match(res.error, new RegExp(`Forbidden field "${key}"`));
      }
    });

    it('validates flow_status and strips extraneous unapproved properties', () => {
      const res = validateAgentIntent({ action: 'flow_status', extraIgnored: 123 });
      assert.deepEqual(res, { ok: true, intent: { action: 'flow_status' } });
    });

    it('validates flow_list_assets limits strictly within 1..100', () => {
      assert.deepEqual(validateAgentIntent({ action: 'flow_list_assets' }), {
        ok: true,
        intent: { action: 'flow_list_assets', limit: 20 },
      });
      assert.deepEqual(validateAgentIntent({ action: 'flow_list_assets', limit: 50 }), {
        ok: true,
        intent: { action: 'flow_list_assets', limit: 50 },
      });
      assert.equal(validateAgentIntent({ action: 'flow_list_assets', limit: 0 }).ok, false);
      assert.equal(validateAgentIntent({ action: 'flow_list_assets', limit: 101 }).ok, false);
      assert.equal(validateAgentIntent({ action: 'flow_list_assets', limit: 4.5 }).ok, false);
    });

    it('validates flow_download_asset, defaults to 0-credit 1080p_upscaled, and guards 4k_upscaled_paid', () => {
      const def = validateAgentIntent({
        action: 'flow_download_asset',
        assetId: 'asset_veo31_clip01',
      });
      assert.deepEqual(def, {
        ok: true,
        intent: {
          action: 'flow_download_asset',
          assetId: 'asset_veo31_clip01',
          exportTier: '1080p_upscaled',
          allowPaid4k: false,
        },
      });

      // Block path traversal in assetId
      assert.equal(
        validateAgentIntent({ action: 'flow_download_asset', assetId: '../etc/passwd' }).ok,
        false
      );
      assert.equal(
        validateAgentIntent({ action: 'flow_download_asset', assetId: 'ab' }).ok,
        false
      );
      assert.equal(
        validateAgentIntent({
          action: 'flow_download_asset',
          assetId: 'valid_asset_1',
          exportTier: '8k_ultra',
        }).ok,
        false
      );

      // Paid 4K tier blocked without explicit allowPaid4k: true
      const blocked4k = validateAgentIntent({
        action: 'flow_download_asset',
        assetId: 'valid_asset_1',
        exportTier: '4k_upscaled_paid',
      });
      assert.equal(blocked4k.ok, false);
      assert.match(blocked4k.error, /50 Flow credits/);

      // Paid 4K tier permitted when allowPaid4k: true
      const allowed4k = validateAgentIntent({
        action: 'flow_download_asset',
        assetId: 'valid_asset_1',
        exportTier: '4k_upscaled_paid',
        allowPaid4k: true,
      });
      assert.deepEqual(allowed4k, {
        ok: true,
        intent: {
          action: 'flow_download_asset',
          assetId: 'valid_asset_1',
          exportTier: '4k_upscaled_paid',
          allowPaid4k: true,
        },
      });
    });

    it('validates flow_quote and flow_generate with mandatory maxCredits and clean model/prompt constraints', () => {
      const validQuote = validateAgentIntent({
        action: 'flow_quote',
        mediaType: 'image',
        prompt: 'A minimalist glass prism refracting cyan light on dark slate',
        maxCredits: 0,
      });
      assert.deepEqual(validQuote, {
        ok: true,
        intent: {
          action: 'flow_quote',
          mediaType: 'image',
          prompt: 'A minimalist glass prism refracting cyan light on dark slate',
          model: 'Nano Banana 2.1',
          maxCredits: 0,
        },
      });

      const validGen = validateAgentIntent({
        action: 'flow_generate',
        mediaType: 'video',
        prompt: 'Slow dolly shot across volcanic black sand beach at twilight',
        model: 'Veo 3.1 - Fast',
        maxCredits: 25,
        aspectRatio: '9:16',
        durationSec: 8,
        startFrameAssetId: 'frame_nb21_009',
      });
      assert.deepEqual(validGen, {
        ok: true,
        intent: {
          action: 'flow_generate',
          mediaType: 'video',
          prompt: 'Slow dolly shot across volcanic black sand beach at twilight',
          model: 'Veo 3.1 - Fast',
          maxCredits: 25,
          aspectRatio: '9:16',
          durationSec: 8,
          startFrameAssetId: 'frame_nb21_009',
        },
      });

      // Missing or invalid maxCredits must fail
      assert.equal(
        validateAgentIntent({
          action: 'flow_generate',
          mediaType: 'video',
          prompt: 'Missing maxCredits',
        }).ok,
        false
      );
      assert.equal(
        validateAgentIntent({
          action: 'flow_generate',
          mediaType: 'video',
          prompt: 'Negative maxCredits',
          maxCredits: -1,
        }).ok,
        false
      );
      assert.equal(
        validateAgentIntent({
          action: 'flow_generate',
          mediaType: 'video',
          prompt: 'Excessive maxCredits',
          maxCredits: 501,
        }).ok,
        false
      );

      // Invalid mediaType, prompt length, model injection, aspectRatio, durationSec, startFrameAssetId
      assert.equal(
        validateAgentIntent({
          action: 'flow_quote',
          mediaType: 'audio',
          prompt: 'test',
          maxCredits: 10,
        }).ok,
        false
      );
      assert.equal(
        validateAgentIntent({
          action: 'flow_quote',
          mediaType: 'image',
          prompt: '   ',
          maxCredits: 10,
        }).ok,
        false
      );
      assert.equal(
        validateAgentIntent({
          action: 'flow_quote',
          mediaType: 'image',
          prompt: 'x'.repeat(MAX_PROMPT_LENGTH + 1),
          maxCredits: 10,
        }).ok,
        false
      );
      assert.equal(
        validateAgentIntent({
          action: 'flow_quote',
          mediaType: 'image',
          prompt: 'test',
          model: 'Veo<img onerror=1>',
          maxCredits: 10,
        }).ok,
        false
      );
      assert.equal(
        validateAgentIntent({
          action: 'flow_generate',
          mediaType: 'video',
          prompt: 'test',
          maxCredits: 10,
          aspectRatio: '21:9',
        }).ok,
        false
      );
      assert.equal(
        validateAgentIntent({
          action: 'flow_generate',
          mediaType: 'video',
          prompt: 'test',
          maxCredits: 10,
          durationSec: 2,
        }).ok,
        false
      );
      assert.equal(
        validateAgentIntent({
          action: 'flow_generate',
          mediaType: 'video',
          prompt: 'test',
          maxCredits: 10,
          startFrameAssetId: '../bad/path',
        }).ok,
        false
      );
    });

    it('validates referenceAssetIds (1..3 cap, trimming, and traversal/injection rejection) identically in root and extension protocols', () => {
      assert.equal(MAX_REFERENCE_ASSETS, 3);
      assert.equal(EXT_MAX_REFERENCE_ASSETS, 3);

      for (const validator of [validateAgentIntent, validateExtensionIntent]) {
        // Accepts 1 to 3 trimmed alphanumeric reference asset IDs alongside startFrameAssetId
        const validThree = validator({
          action: 'flow_generate',
          mediaType: 'image',
          prompt: 'Wide shot of barista at espresso counter matching anchors',
          maxCredits: 0,
          aspectRatio: '9:16',
          referenceAssetIds: ['  fbm_image_char01  ', 'fbm_image_set02', 'anchor-prop_03'],
        });
        assert.deepEqual(validThree, {
          ok: true,
          intent: {
            action: 'flow_generate',
            mediaType: 'image',
            prompt: 'Wide shot of barista at espresso counter matching anchors',
            model: 'Nano Banana 2.1',
            maxCredits: 0,
            aspectRatio: '9:16',
            referenceAssetIds: ['fbm_image_char01', 'fbm_image_set02', 'anchor-prop_03'],
          },
        });

        const validVideoCombo = validator({
          action: 'flow_quote',
          mediaType: 'video',
          prompt: 'Subtle camera push-in with rising steam',
          model: 'Veo 3.1 - Lite',
          maxCredits: 20,
          startFrameAssetId: 'fbm_image_shot01_kf',
          referenceAssetIds: ['fbm_image_char01'],
        });
        assert.equal(validVideoCombo.ok, true);
        assert.equal(validVideoCombo.intent.startFrameAssetId, 'fbm_image_shot01_kf');
        assert.deepEqual(validVideoCombo.intent.referenceAssetIds, ['fbm_image_char01']);

        // Rejects > 3 reference assets (Google Flow <= 3 Ingredients cap)
        const fourRefs = validator({
          action: 'flow_generate',
          mediaType: 'image',
          prompt: 'Too many ingredients',
          maxCredits: 0,
          referenceAssetIds: ['ref_001', 'ref_002', 'ref_003', 'ref_004'],
        });
        assert.equal(fourRefs.ok, false);
        assert.match(fourRefs.error, /1 to 3/);

        // Rejects empty array and non-array payloads
        assert.equal(
          validator({
            action: 'flow_quote',
            mediaType: 'image',
            prompt: 'Empty array',
            maxCredits: 0,
            referenceAssetIds: [],
          }).ok,
          false
        );
        assert.equal(
          validator({
            action: 'flow_quote',
            mediaType: 'image',
            prompt: 'String instead of array',
            maxCredits: 0,
            referenceAssetIds: 'ref_001',
          }).ok,
          false
        );
        assert.equal(
          validator({
            action: 'flow_quote',
            mediaType: 'image',
            prompt: 'Non-string item',
            maxCredits: 0,
            referenceAssetIds: [12345],
          }).ok,
          false
        );

        // Rejects path traversal, URLs, HTML/script injection, too-short, and >80-char IDs
        const badEntries = [
          '../etc/passwd',
          'ref/../../secret',
          'https://flow.google.com/project/1',
          'bad<script>id',
          'id with spaces',
          'ab',
          'a'.repeat(81),
        ];
        for (const badId of badEntries) {
          const res = validator({
            action: 'flow_generate',
            mediaType: 'video',
            prompt: 'Injection attempt',
            maxCredits: 20,
            referenceAssetIds: ['valid_ref_01', badId],
          });
          assert.equal(res.ok, false, `Expected referenceAssetIds entry "${badId}" to be rejected`);
        }
      }
    });
  });

  describe('computeHumanJitterMs', () => {
    it('produces CSPRNG jitter values strictly within the configured bounds', () => {
      for (let i = 0; i < 100; i += 1) {
        const d = computeHumanJitterMs();
        assert.equal(Number.isInteger(d), true);
        assert.equal(d >= DEFAULT_JITTER_RANGE_MS.minMs, true);
        assert.equal(d <= DEFAULT_JITTER_RANGE_MS.maxMs, true);
      }

      for (let i = 0; i < 50; i += 1) {
        const custom = computeHumanJitterMs(100, 105);
        assert.equal(custom >= 100 && custom <= 105, true);
      }
    });

    it('returns minMs cleanly when maxMs <= minMs', () => {
      assert.equal(computeHumanJitterMs(500, 500), 500);
      assert.equal(computeHumanJitterMs(500, 200), 500);
    });
  });
});
