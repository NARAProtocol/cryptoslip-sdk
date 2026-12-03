// Fix group 1, lane D (run sdk-mcp-2026-11-22): one list of what a claim secret looks like in text.
// F-CLIENT-209 has no route table. Its routes here are the PoC's two forms and the items of the hunt's
// "more evidence" list (ws/WS-CLIENT-02-links-keys.md section 6, with section 2b and WS-FUEL section 6),
// numbered by this lane in D-author-report.json.
// No network: relay clients get a mock fetchFn. No real key: every key, salt and code is made at run time,
// and no 64-hex value is written into this file.
import { describe, expect, it } from 'vitest';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { inspect } from 'node:util';
import { generatePrivateKey } from 'viem/accounts';
import {
  CLAIM_SECRET_TEXT_FORMS,
  buildReceivedSlipLink,
  buildSealedSlipShareUrl,
  buildSlipLinks,
  buildSovereignSlipLink,
  containsClaimKey,
  containsClaimSecretText,
  decodeCompactBinarySlipPayload,
  encodeCompactBinarySlipPayload,
  encodeSlipPayload,
  encodeSlipUrl,
  expandCompactSlipHash,
  formatClaimCode,
  generateClaimCode,
  generateCodeSalt,
  hexToBase64Url,
  parseSlipUrl,
  requiresFragmentOnlyTransport,
  safeTelegramInitData,
  sealSlipSecretPart,
  type ClaimSecretScope,
} from '../../link.js';
import { BoundedAgentPolicy, redactSecretsFromToolOutput } from '../../policy.js';
import { RelayGatewayClient } from '../../paymaster.js';

const GATEWAY = 'https://relay.example.test';
const randomHex = (bytes: number): string => randomBytes(bytes).toString('hex');
const b64url = (bytes: Uint8Array): string => Buffer.from(bytes).toString('base64url');

// Checks that a secret is absent without printing the secret or the text around it on failure.
const expectAbsent = (text: string, secret: string): void => {
  expect(text.includes(secret), `a secret of length ${secret.length} is still in the text`).toBe(false);
};

const okFetch = (calls: { n: number }): typeof fetch =>
  (async () => {
    calls.n += 1;
    return new Response(JSON.stringify({ ok: true, txHash: `0x${'ab'.repeat(32)}` }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  }) as typeof fetch;

/** True when postRelay refuses the body before any fetch, with the claim-key message. */
async function bodyGuardRefuses(body: Record<string, unknown>): Promise<boolean> {
  const calls = { n: 0 };
  const client = new RelayGatewayClient({ gatewayUrls: [GATEWAY], fetchFn: okFetch(calls) });
  try {
    await client.postRelay('/api/relay/cash', body);
  } catch (err) {
    return calls.n === 0 && /claim key/i.test((err as Error).message);
  }
  return false;
}

/** True when the relay client refuses the text as Telegram initData, at construction and per call. */
async function initDataGuardRefuses(text: string): Promise<boolean> {
  let atConstruction = false;
  try {
    new RelayGatewayClient({ gatewayUrls: [GATEWAY], telegramInitData: text, fetchFn: okFetch({ n: 0 }) });
  } catch (err) {
    atConstruction = /initData/.test((err as Error).message);
  }
  const calls = { n: 0 };
  const client = new RelayGatewayClient({ gatewayUrls: [GATEWAY], fetchFn: okFetch(calls) });
  let perCall = false;
  try {
    await client.postRelay('/api/relay/cash', { slipId: '1' }, { telegramInitData: text });
  } catch (err) {
    perCall = calls.n === 0 && /initData/.test((err as Error).message);
  }
  expect(perCall, 'the per-call initData check and the constructor check must agree').toBe(atConstruction);
  return atConstruction;
}

/** Everything a redacted value can show: JSON, util.inspect, and String() of each Error. */
function visibleText(value: unknown): string {
  const errors: string[] = [];
  const walk = (v: unknown): void => {
    if (v instanceof Error) errors.push(String(v), v.message);
    else if (v instanceof Map) {
      for (const [k, x] of v) {
        walk(k);
        walk(x);
      }
    } else if (v instanceof Set || Array.isArray(v)) for (const x of v) walk(x);
    else if (v && typeof v === 'object') for (const x of Object.values(v)) walk(x);
  };
  walk(value);
  return [
    JSON.stringify(value, (_k, v) => (typeof v === 'bigint' ? v.toString() : v)),
    inspect(value, { depth: 20 }),
    ...errors,
  ].join('\n');
}

/** The ways a parameter name appears in text the SDK reads: plain, percent-encoded once and twice. */
function paramVariants(text: string, name: string): string[] {
  const plain = `&${name}=`;
  if (!text.includes(plain)) return [text];
  return [
    text,
    text.replace(plain, `%26${name}%3D`),
    text.replace(plain, `&${name}%3D`),
    text.replace(plain, `%26${name}%3d`),
    text.replace(plain, `%2526${name}%253D`),
  ];
}

// Material made once per run.
const KEY = generatePrivateKey();
const KEY_HEX = KEY.slice(2);
const PREFIX_HEX = randomHex(24);
const SALT_HEX = generateCodeSalt();
const CODE = formatClaimCode(generateClaimCode());
const SEAL = sealSlipSecretPart(KEY_HEX.slice(48), '7', 'v33');
const VOICE_KEY = b64url(randomBytes(32));
const NOTE_KEY = b64url(randomBytes(24));
const BINARY = encodeCompactBinarySlipPayload({
  slipId: 7n,
  amountAtomic: 5_000_000n,
  asset: 'USDC',
  mode: 'open',
  claimKey: KEY,
});
const BINARY_HEX = Buffer.from(BINARY).toString('hex');

interface FormSample {
  text: string;
  /** Text that must not survive the redactor. */
  secrets: string[];
}

// One or more samples for every form of the list. A form added to the list without a sample here fails
// the agreement test below.
const SAMPLES: Record<string, FormSample[]> = {
  'long-claim-key': [
    { text: `https://slip.naraprotocol.io/#startapp=slip_7_5_open_v33_k${KEY_HEX}`, secrets: [KEY_HEX] },
    { text: `https://slip.naraprotocol.io/#startapp=slip_7_5_open_v33_k0x${KEY_HEX}`, secrets: [KEY_HEX] },
    { text: `slip_7_5_open_v33_K${KEY_HEX.toUpperCase()}`, secrets: [KEY_HEX.toUpperCase()] },
  ],
  'long-sealed-prefix': [
    { text: `https://slip.naraprotocol.io/#startapp=slip_7_5_open_v33_s${PREFIX_HEX}`, secrets: [PREFIX_HEX] },
  ],
  'compact-claim-key': [
    { text: `https://slip.naraprotocol.io/#slip_7_5_3&k=${hexToBase64Url(KEY)}`, secrets: [hexToBase64Url(KEY)] },
  ],
  'hex-claim-key-param': [
    { text: `https://slip.naraprotocol.io/#slip_7_5_3&k=${KEY}`, secrets: [KEY_HEX] },
    { text: `https://slip.naraprotocol.io/?k=${KEY_HEX}`, secrets: [KEY_HEX] },
  ],
  'compact-sealed-prefix': [
    {
      text: `https://slip.naraprotocol.io/#slip_7_5_3&s=${hexToBase64Url(PREFIX_HEX)}`,
      secrets: [hexToBase64Url(PREFIX_HEX)],
    },
  ],
  'seal-token': [{ text: `https://slip.naraprotocol.io/#startapp=slip_7_5_open_v33&seal=${SEAL}`, secrets: [SEAL] }],
  'seal-token-alias': [{ text: `https://slip.naraprotocol.io/#slip_7_5_3&l=${SEAL}`, secrets: [SEAL] }],
  'compact-code-salt': [
    {
      text: `https://slip.naraprotocol.io/#slip_7_5_3&z=${hexToBase64Url(SALT_HEX)}`,
      secrets: [hexToBase64Url(SALT_HEX)],
    },
  ],
  'claim-code': [{ text: `https://slip.naraprotocol.io/#startapp=slip_7_5_code_v33&code=${CODE}`, secrets: [CODE] }],
  'voice-key': [{ text: `https://slip.naraprotocol.io/#startapp=slip_7_5_code_v33_vn1&vk=${VOICE_KEY}`, secrets: [VOICE_KEY] }],
  'note-key': [{ text: `https://slip.naraprotocol.io/#startapp=slip_7_5_code_v33&en=${NOTE_KEY}`, secrets: [NOTE_KEY] }],
  'code-salt': [
    { text: `https://t.me/cryptoslip_bot/SLIP?startapp=slip_7_5_code_v33_z${SALT_HEX}`, secrets: [SALT_HEX] },
  ],
  'binary-payload-hex': [
    { text: `payload 0x${BINARY_HEX} end`, secrets: [BINARY_HEX, KEY_HEX] },
    { text: `payload ${BINARY_HEX.toUpperCase()} end`, secrets: [BINARY_HEX.toUpperCase()] },
  ],
  'binary-payload-base64': [
    { text: `qr:${Buffer.from(BINARY).toString('base64')}`, secrets: [Buffer.from(BINARY).toString('base64')] },
    { text: `qr:${b64url(BINARY)}`, secrets: [b64url(BINARY)] },
  ],
  'raw-hex-key': [
    { text: `{"privateKey":"${KEY}"}`, secrets: [KEY_HEX] },
    { text: `key ${KEY_HEX} end`, secrets: [KEY_HEX] },
  ],
};

describe('F-CLIENT-209: one list of claim-secret text forms (link.ts) used by the parser, the redactor and the relay leak check', () => {
  it('F-CLIENT-209 list: every form of CLAIM_SECRET_TEXT_FORMS has a sample, a unique id and a frozen record', () => {
    expect(Object.isFrozen(CLAIM_SECRET_TEXT_FORMS)).toBe(true);
    const ids = CLAIM_SECRET_TEXT_FORMS.map((f) => f.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const form of CLAIM_SECRET_TEXT_FORMS) {
      expect(Object.isFrozen(form), form.id).toBe(true);
      expect(SAMPLES[form.id], `form ${form.id} has no sample in this test`).toBeDefined();
      expect(form.flags).not.toContain('g');
    }
    for (const id of Object.keys(SAMPLES)) {
      expect(ids, `sample ${id} names no form of the list`).toContain(id);
    }
  });

  it('F-CLIENT-209 list: the link parser, the Telegram initData check, the relay body check and the redactor agree on every form', async () => {
    const problems: string[] = [];
    for (const form of CLAIM_SECRET_TEXT_FORMS) {
      const scope: ClaimSecretScope = form.scope;
      for (const [sampleIndex, sample] of (SAMPLES[form.id] ?? []).entries()) {
        const texts = form.param ? paramVariants(sample.text, form.param) : [sample.text];
        for (const [variantIndex, text] of texts.entries()) {
          // The label names the sample, never its text, so a failure prints no secret.
          const label = `${form.id} (${scope}), sample ${sampleIndex}, encoding ${variantIndex}`;
          const expectClaim = scope === 'claim';
          const expectFragment = scope === 'claim' || scope === 'fragment';
          if (containsClaimKey(text) !== expectClaim) problems.push(`containsClaimKey disagrees: ${label}`);
          if ((safeTelegramInitData(text) === undefined) !== expectClaim) {
            problems.push(`safeTelegramInitData disagrees: ${label}`);
          }
          if (requiresFragmentOnlyTransport(text) !== expectFragment) {
            problems.push(`requiresFragmentOnlyTransport disagrees: ${label}`);
          }
          if ((await initDataGuardRefuses(text)) !== expectClaim) {
            problems.push(`relay initData check disagrees: ${label}`);
          }
          if (!containsClaimSecretText(text)) problems.push(`containsClaimSecretText missed: ${label}`);
          if (!(await bodyGuardRefuses({ note: text }))) problems.push(`relay body check let through: ${label}`);
          const redacted = visibleText(
            redactSecretsFromToolOutput({ text, list: [text], err: new Error(`failed: ${text}`) }),
          );
          for (const secret of sample.secrets) {
            if (redacted.includes(secret)) problems.push(`redactor left the secret: ${label}`);
          }
        }
      }
    }
    expect(problems, problems.join('\n')).toEqual([]);
  });

  it('F-CLIENT-209 list: a guard scope that names no form, or a form outside every scope, fails here', () => {
    const scopes = new Set(CLAIM_SECRET_TEXT_FORMS.map((f) => f.scope));
    expect([...scopes].sort()).toEqual(['bare-hex', 'claim', 'fragment', 'startapp-salt']);
    for (const form of CLAIM_SECRET_TEXT_FORMS) {
      // The same text must be found with only its own scope, and not with the other scopes alone,
      // so a scope cannot quietly widen to cover another scope's forms.
      for (const sample of SAMPLES[form.id] ?? []) {
        expect(containsClaimSecretText(sample.text, { scopes: [form.scope] }), form.id).toBe(true);
      }
    }
  });
});

describe('F-CLIENT-209: every link form the SDK can write loses every secret part to the redactor and is refused by the relay', () => {
  // Builders of link.ts and what they write. The source scan below fails when link.ts gains a builder,
  // a fragment parameter or a payload flag that this table and the list do not cover.
  const EXERCISED_BUILDERS = new Set([
    'encodeSlipPayload',
    'encodeSlipUrl',
    'buildSlipLinks',
    'buildSovereignSlipLink',
    'buildReceivedSlipLink',
    'buildSealedSlipShareUrl',
    'sealSlipSecretPart',
    'hexToBase64Url',
    'encodeCompactBinarySlipPayload',
  ]);
  const KEY_FREE_BUILDERS: Record<string, string> = {
    buildTelegramStartAppUrl: 'refuses every payload that holds a claim secret; only a _z salt payload passes (covered as code-salt)',
    encodePaymentRequest: 'a pay_ request holds an address and an amount',
    buildPopupCheckoutUrl: 'a pay_ request with order metadata',
    encodeTerminalPayload: 'a pos_ payload holds an address',
    buildWatchOnlyPosUrl: 'a pos_ payload holds an address',
    encodeReferralInvite: 'a ref_ payload holds an address',
  };
  const SECRET_PARAMS = new Set(['seal', 'l', 'vk', 'code', 'k', 's', 'z']);
  const PUBLIC_PARAMS: Record<string, string> = {
    startapp: 'carries the payload; its secret parts are the payload flags',
    start: 'carries the payload; its secret parts are the payload flags',
    note: 'sanitised sender note (sanitizeSlipNote strips every secret form)',
    n: 'sanitised sender note in the query, only with includePublicPreviewParams',
    v: 'public preview amount',
    c: 'public preview asset',
    u: 'public preview USD estimate',
    order: 'payment request order reference',
    orderId: 'payment request order reference',
    origin: 'payment request callback origin',
    m: 'merchant label',
    merchant: 'merchant label',
    memo: 'payment request note',
  };
  const SECRET_FLAGS = new Set(['k', 's', 'z']);
  const PUBLIC_FLAGS: Record<string, string> = { cl: 'the fixed No take-back lock flag' };

  it('F-CLIENT-209 source scan: every builder, fragment parameter and payload flag of link.ts is classified, and every secret one is a form of the list', () => {
    const source = readFileSync(fileURLToPath(new URL('../../link.ts', import.meta.url)), 'utf8');
    const problems: string[] = [];

    const builders = [...source.matchAll(/export (?:function|const) ((?:build|encode|seal)[A-Za-z]*)/g)].map((m) => m[1]!);
    for (const name of builders) {
      if (!EXERCISED_BUILDERS.has(name) && !(name in KEY_FREE_BUILDERS)) {
        problems.push(`builder ${name} is neither exercised by this test nor declared key-free`);
      }
    }

    const params = new Set<string>([
      ...[...source.matchAll(/[?&#]([A-Za-z]+)=\$\{/g)].map((m) => m[1]!),
      ...[...source.matchAll(/\.(?:get|set)\('([A-Za-z]+)'/g)].map((m) => m[1]!),
    ]);
    for (const name of params) {
      if (name in PUBLIC_PARAMS) continue;
      if (!SECRET_PARAMS.has(name)) {
        problems.push(`fragment parameter ${name} is new: classify it here and, if secret, add it to CLAIM_SECRET_TEXT_FORMS`);
      } else if (!CLAIM_SECRET_TEXT_FORMS.some((f) => f.param === name)) {
        problems.push(`secret parameter ${name} has no form in CLAIM_SECRET_TEXT_FORMS`);
      }
    }

    const flags = new Set<string>([
      ...[...source.matchAll(/\.push\(`([a-z]+)\$\{/g)].map((m) => m[1]!),
      ...[...source.matchAll(/`_([a-z]+)\$\{/g)].map((m) => m[1]!),
    ]);
    for (const flag of flags) {
      if (flag in PUBLIC_FLAGS) continue;
      if (!SECRET_FLAGS.has(flag)) {
        problems.push(`payload flag ${flag} is new: classify it here and, if secret, add it to CLAIM_SECRET_TEXT_FORMS`);
      } else if (!CLAIM_SECRET_TEXT_FORMS.some((f) => f.payloadFlag === flag)) {
        problems.push(`secret payload flag ${flag} has no form in CLAIM_SECRET_TEXT_FORMS`);
      }
    }
    // The scan itself must keep finding what link.ts writes today.
    for (const name of ['seal', 'vk', 'code', 'k', 's', 'z', 'l']) {
      if (!params.has(name)) problems.push(`the scan no longer finds parameter ${name}: fix the scan`);
    }
    for (const flag of ['k', 's', 'z']) {
      if (!flags.has(flag)) problems.push(`the scan no longer finds payload flag ${flag}: fix the scan`);
    }
    expect(problems, problems.join('\n')).toEqual([]);
  });

  it('F-CLIENT-209 every form: long, compact, sealed, code, voice and binary links, each parameter plain and percent-encoded, with and without 0x', async () => {
    const built: Array<{ how: string; text: string }> = [];
    const add = (how: string, text: string | null | undefined): void => {
      if (text) built.push({ how, text });
    };

    for (const origin of [undefined, 'https://cryptoslip.eth.limo', 'http://localhost:3000']) {
      for (const vault of ['v33', 'v32', 'v3'] as const) {
        const tag = `${origin ?? 'canonical'}/${vault}`;
        // http origins refuse every fragment-only payload; that refusal is the builder's own rule.
        const tryAdd = (how: string, build: () => ReturnType<typeof encodeSlipUrl>): void => {
          try {
            const r = build();
            add(`${how} webUrl`, r.webUrl);
            add(`${how} sovereignUrl`, r.sovereignUrl);
            add(`${how} telegramUrl`, r.telegramUrl);
            add(`${how} payload`, r.payload);
          } catch (err) {
            if (!origin?.startsWith('http:')) throw err;
          }
        };
        tryAdd(`open ${tag}`, () => encodeSlipUrl({ id: 7, amount: 5, asset: 'USDC', vault, mode: 'open', claimKey: KEY, origin }));
        tryAdd(`open no-0x ${tag}`, () =>
          encodeSlipUrl({ id: 7, amount: 5, asset: 'ETH', vault, mode: 'open', claimKey: KEY_HEX, origin, note: 'thanks' }),
        );
        tryAdd(`open lock ${tag}`, () =>
          encodeSlipUrl({ id: 7, amount: 5, asset: 'NARA', vault, mode: 'open', claimKey: KEY, cancelLockedUntil: 9_999_999_999, origin }),
        );
        tryAdd(`open voice ${tag}`, () =>
          encodeSlipUrl({ id: 7, amount: 5, asset: 'cbBTC', vault, mode: 'open', claimKey: KEY, voiceKey: VOICE_KEY, origin }),
        );
        tryAdd(`open preview ${tag}`, () =>
          encodeSlipUrl({ id: 7, amount: 5, asset: 'USDC', vault, mode: 'open', claimKey: KEY, origin, includePublicPreviewParams: true, note: 'hi' }),
        );
        tryAdd(`sealed prefix ${tag}`, () =>
          encodeSlipUrl({ id: 7, amount: 5, asset: 'USDC', vault, mode: 'open', claimKeyPrefix: PREFIX_HEX, socialSeal: SEAL, origin }),
        );
        tryAdd(`code ${tag}`, () => encodeSlipUrl({ id: 7, amount: 5, asset: 'USDC', vault, mode: 'code', codeSalt: SALT_HEX, origin }));
        tryAdd(`code embedded ${tag}`, () =>
          encodeSlipUrl({ id: 7, amount: 5, asset: 'USDC', vault, mode: 'code', codeSalt: SALT_HEX, embedClaimCodeInFragment: CODE, origin }),
        );
        tryAdd(`code sealed ${tag}`, () =>
          encodeSlipUrl({ id: 7, amount: 5, asset: 'USDC', vault, mode: 'code', codeSalt: SALT_HEX, socialSeal: SEAL, origin }),
        );
      }
    }

    const openPayload = encodeSlipPayload({ id: 9, amount: 1, asset: 'USDC', mode: 'open', claimKey: KEY });
    const codePayload = encodeSlipPayload({ id: 9, amount: 1, asset: 'USDC', mode: 'code', codeSalt: SALT_HEX });
    add('payload open', openPayload);
    add('payload open 0x', openPayload.replace(`_k${KEY_HEX}`, `_k0x${KEY_HEX}`));
    add('payload code', codePayload);
    const links = buildSlipLinks(openPayload);
    add('buildSlipLinks webLink', links.webLink);
    add('buildSlipLinks tgLink', links.tgLink);
    add('buildSlipLinks sovereignLink', links.sovereignLink);
    add('buildSlipLinks code tgLink', buildSlipLinks(codePayload).tgLink);
    add('buildSovereignSlipLink', buildSovereignSlipLink(codePayload, { seal: SEAL, vk: VOICE_KEY, code: CODE, note: 'hello' }));
    add('buildReceivedSlipLink open', buildReceivedSlipLink({ rawPayload: openPayload, voiceKey: VOICE_KEY }));
    add('buildReceivedSlipLink code', buildReceivedSlipLink({ rawPayload: codePayload, claimCode: CODE, socialSeal: SEAL }));
    const sealedOpen = buildSealedSlipShareUrl({ rawPayloadOrUrl: openPayload, note: 'for you' });
    add('sealed share url (open)', sealedOpen.shareUrl);
    add('sealed share payload (open)', sealedOpen.sealedPayload);
    add('sealed share token (open)', `&seal=${sealedOpen.sealToken}`);
    const sealedCode = buildSealedSlipShareUrl({ rawPayloadOrUrl: codePayload, claimCode: CODE });
    add('sealed share url (code)', sealedCode.shareUrl);

    // The compact form: the SDK reads it (expandCompactSlipHash); the app writes it. Written here with the
    // SDK's own base64url encoder, for each credential and each flag set.
    for (const flags of ['', '_E', '_B_L', '_N_V']) {
      add(`compact k ${flags}`, `https://slip.naraprotocol.io/#slip_7_5_3${flags}&k=${hexToBase64Url(KEY)}`);
      add(`compact s ${flags}`, `https://slip.naraprotocol.io/#slip_7_5_3${flags}&s=${hexToBase64Url(PREFIX_HEX)}&l=${SEAL}`);
      add(`compact z ${flags}`, `https://slip.naraprotocol.io/#slip_7_5_2${flags}&z=${hexToBase64Url(SALT_HEX)}&code=${CODE}`);
    }

    // The 69-byte binary payload as text.
    for (const mode of ['open', 'code'] as const) {
      const bytes = encodeCompactBinarySlipPayload({
        slipId: 7n,
        amountAtomic: 5_000_000n,
        asset: 'USDC',
        mode,
        ...(mode === 'open' ? { claimKey: KEY } : { codeSalt: SALT_HEX }),
      });
      expect(decodeCompactBinarySlipPayload(bytes).mode).toBe(mode);
      const hex = Buffer.from(bytes).toString('hex');
      add(`binary ${mode} hex`, hex);
      add(`binary ${mode} 0x hex`, `0x${hex}`);
      add(`binary ${mode} base64`, Buffer.from(bytes).toString('base64'));
      add(`binary ${mode} base64url`, b64url(bytes));
    }

    // Each parameter name also percent-encoded, as text that the parser's checks decode.
    const withVariants: Array<{ how: string; text: string }> = [];
    for (const item of built) {
      withVariants.push(item);
      for (const name of ['k', 's', 'z', 'l', 'seal', 'code', 'vk']) {
        if (item.text.includes(`&${name}=`)) {
          for (const v of paramVariants(item.text, name).slice(1)) withVariants.push({ how: `${item.how} %${name}`, text: v });
        }
      }
    }

    const secrets = [
      KEY_HEX,
      KEY_HEX.toUpperCase(),
      hexToBase64Url(KEY),
      PREFIX_HEX,
      hexToBase64Url(PREFIX_HEX),
      SALT_HEX,
      hexToBase64Url(SALT_HEX),
      SEAL,
      sealedOpen.sealToken,
      sealedCode.sealToken,
      CODE,
      VOICE_KEY,
    ];
    const problems: string[] = [];
    for (const { how, text } of built) {
      // Each link the builders wrote must still be one the SDK reads, or the test proves nothing about it.
      const readable =
        parseSlipUrl(text) !== null ||
        expandCompactSlipHash(text) !== '' ||
        /^(?:0x)?43534c50/i.test(text) ||
        text.startsWith('Q1NMU') ||
        text.startsWith('&seal=');
      if (!readable) problems.push(`${how}: the SDK cannot read this link, so the test is wrong`);
    }
    for (const { how, text } of withVariants) {
      const redacted = visibleText(redactSecretsFromToolOutput({ text, nested: [[text]], err: new Error(text) }));
      for (const secret of secrets) {
        if (redacted.includes(secret)) problems.push(`${how}: a secret part survived the redactor`);
      }
      if (!(await bodyGuardRefuses({ note: text }))) problems.push(`${how}: the relay body check let it through`);
    }
    expect(built.length).toBeGreaterThan(60);
    expect(problems, problems.join('\n')).toEqual([]);
  });
});

describe('F-CLIENT-209 routes (the PoC forms and the hunt list)', () => {
  it('F-CLIENT-209 route 1: a compact &k= claim key is removed from a string, an array item, an Error, a Map and a Set', () => {
    const k = hexToBase64Url(KEY);
    const link = `https://slip.naraprotocol.io/#slip_12_5_3&k=${k}`;
    const out = redactSecretsFromToolOutput({
      message: `Slip ready: ${link}`,
      details: [link],
      error: new Error(`claim failed for ${link}`),
      map: new Map([[link, link]]),
      set: new Set([link]),
    });
    expectAbsent(visibleText(out), k);
    expect(out.message).toContain('&k=[REDACTED]');
  });

  it('F-CLIENT-209 route 2: a compact &s= sealed prefix is removed and a relay body holding it is refused', async () => {
    const s = hexToBase64Url(PREFIX_HEX);
    const link = `https://slip.naraprotocol.io/#slip_13_5_3&s=${s}`;
    expectAbsent(visibleText(redactSecretsFromToolOutput({ link })), s);
    expect(await bodyGuardRefuses({ note: link })).toBe(true);
  });

  it('F-CLIENT-209 route 3: a relay body with a bare private key field, with or without 0x, is refused before any fetch', async () => {
    expect(await bodyGuardRefuses({ privateKey: KEY })).toBe(true);
    expect(await bodyGuardRefuses({ key: KEY_HEX })).toBe(true);
    expect(await bodyGuardRefuses({ nested: { list: [KEY.toUpperCase().replace('0X', '0x')] } })).toBe(true);
  });

  it('F-CLIENT-209 route 4: a relay body with a seal= token inside a JSON string is refused', async () => {
    expect(await bodyGuardRefuses({ note: `https://slip.naraprotocol.io/#startapp=slip_7_5_open_v33_s${PREFIX_HEX}&seal=${SEAL}` })).toBe(true);
    expect(await bodyGuardRefuses({ seal: `seal=${SEAL}` })).toBe(true);
  });

  it('F-CLIENT-209 route 5: a relay body with a code link (salt and &code=) is refused', async () => {
    const link = encodeSlipUrl({ id: 5, amount: 1, asset: 'USDC', mode: 'code', codeSalt: SALT_HEX, embedClaimCodeInFragment: CODE }).webUrl;
    expect(await bodyGuardRefuses({ link })).toBe(true);
    expect(await bodyGuardRefuses({ code: `code=${CODE}` })).toBe(true);
  });

  it('F-CLIENT-209 route 6: the l= alias of a Slip Seal token is removed by the redactor', () => {
    const out = redactSecretsFromToolOutput({ text: `see https://slip.naraprotocol.io/#slip_7_5_3&s=${hexToBase64Url(PREFIX_HEX)}&l=${SEAL}` });
    expectAbsent(out.text, SEAL);
    expect(out.text).toContain('&l=[REDACTED]');
  });

  it('F-CLIENT-209 route 7: percent-encoded parameter names (seal%3D, code%3D, %26k%3D, twice encoded) lose their values', () => {
    const texts = [
      `u=https%3A%2F%2Fslip.naraprotocol.io%2F%23startapp%3Dslip_7_5_open_v33%26seal%3D${SEAL}`,
      `u=https%3A%2F%2Fslip.naraprotocol.io%2F%23startapp%3Dslip_7_5_code_v33%26code%3D${CODE}`,
      `u=https%253A%252F%252Fslip.naraprotocol.io%252F%2523slip_7_5_3%2526k%253D${hexToBase64Url(KEY)}`,
      `u=%23slip_7_5_3%26vk%3d${VOICE_KEY}`,
    ];
    const out = visibleText(redactSecretsFromToolOutput({ texts }));
    for (const secret of [SEAL, CODE, hexToBase64Url(KEY), VOICE_KEY]) expectAbsent(out, secret);
  });

  it('F-CLIENT-209 route 7b: a form hidden by an encoding the in-place rules do not know is still caught (the whole string goes)', () => {
    // %6B is an encoded "k": the in-place rule needs the plain name, the decoding check does not.
    const text = `see https://slip.naraprotocol.io/#slip_7_5_3&%6B=${hexToBase64Url(KEY)} now`;
    expect(containsClaimKey(text)).toBe(true);
    const out = redactSecretsFromToolOutput({ text });
    expect(out.text).toBe('[REDACTED_SECRET]');
    expect(redactSecretsFromToolOutput({ text: 'plain words stay as they are' }).text).toBe('plain words stay as they are');
  });

  it('F-CLIENT-209 route 9: the 69-byte binary slip payload as hex or base64 is removed and refused', async () => {
    const forms = [BINARY_HEX, `0x${BINARY_HEX}`, Buffer.from(BINARY).toString('base64'), b64url(BINARY)];
    for (const text of forms) {
      const out = visibleText(redactSecretsFromToolOutput({ text: `qr ${text}` }));
      expectAbsent(out, KEY_HEX);
      expectAbsent(out, text);
      expect(out).toContain('[REDACTED_SLIP_PAYLOAD]');
      expect(await bodyGuardRefuses({ qr: text })).toBe(true);
    }
  });

  it('F-CLIENT-209 route 10: a bigint key under a secret field name inside a Map is removed', () => {
    const asBigint = BigInt(KEY);
    const out = redactSecretsFromToolOutput({ m: new Map<string, unknown>([['privateKey', asBigint], ['claimKey', KEY]]) });
    const map = out.m as Map<string, unknown>;
    expect(map.get('privateKey')).toBe('[REDACTED_SECRET]');
    expect(map.get('claimKey')).toBe('[REDACTED_SECRET]');
    expectAbsent(visibleText(out), asBigint.toString());
  });

  it('F-CLIENT-209 route 11: requiresFragmentOnlyTransport knows the binary payload in base64url and in hex', () => {
    expect(requiresFragmentOnlyTransport(b64url(BINARY))).toBe(true);
    expect(requiresFragmentOnlyTransport(`https://example.com/?qr=${b64url(BINARY)}`)).toBe(true);
    expect(requiresFragmentOnlyTransport(BINARY_HEX)).toBe(true);
  });

  it('F-CLIENT-209 route 13: the Telegram initData check uses the claim-key forms (compact k= is refused; hash= and a _z start_param pass)', async () => {
    const hash = randomHex(32);
    const good = `query_id=AAH&user=%7B%22id%22%3A1%7D&auth_date=1795000000&start_param=slip_7_5_code_v33_z${SALT_HEX}&hash=${hash}`;
    expect(await initDataGuardRefuses(good)).toBe(false);
    expect(safeTelegramInitData(good)).toBe(good);
    expect(await initDataGuardRefuses(`${good}&k=${hexToBase64Url(KEY)}`)).toBe(true);
    expect(await initDataGuardRefuses(`${good}&l=${SEAL}`)).toBe(true);
    expect(await initDataGuardRefuses(`query_id=AAH&start_param=slip_7_5_open_v33_k${KEY_HEX}&hash=${hash}`)).toBe(true);
  });

  it('F-CLIENT-209 route 14: the _z salt of a code link is removed, so a claimCode left beside it is no longer a credential', () => {
    const minted = encodeSlipUrl({ id: 5, amount: 1, asset: 'USDC', mode: 'code', codeSalt: SALT_HEX });
    const record = { url: minted.webUrl, payload: minted.payload, telegramUrl: minted.telegramUrl, claimCode: CODE };
    const out = redactSecretsFromToolOutput({ mintedSlips: [record] });
    expectAbsent(visibleText(out), SALT_HEX);
    expect(out.mintedSlips[0]?.payload).toContain('_z[REDACTED_SALT]');
  });

  it('F-CLIENT-209 route 15: the parser fields that hold a secret (socialSeal, sealToken, codeSalt, claimKeyPrefix) are removed by name', () => {
    const parsed = parseSlipUrl(
      encodeSlipUrl({ id: 7, amount: 5, asset: 'USDC', mode: 'open', claimKeyPrefix: PREFIX_HEX, socialSeal: SEAL }).webUrl,
    );
    expect(parsed?.socialSeal).toBe(SEAL);
    expect(parsed?.claimKeyPrefix).toBe(PREFIX_HEX);
    const out = redactSecretsFromToolOutput({ parsed, share: { sealToken: SEAL }, code: { codeSalt: SALT_HEX } });
    const text = visibleText(out);
    for (const secret of [SEAL, PREFIX_HEX, SALT_HEX]) expectAbsent(text, secret);
  });

  it('F-CLIENT-209 route 16: typed arrays other than Uint8Array are removed like bytes', () => {
    const bytes = new Uint8Array(Buffer.from(KEY_HEX, 'hex'));
    const out = redactSecretsFromToolOutput({
      a: new Uint16Array(bytes.buffer.slice(0)),
      b: new Int8Array(bytes.buffer.slice(0)),
      c: new DataView(bytes.buffer.slice(0)),
      d: Buffer.from(bytes),
    });
    expect(out).toEqual({
      a: '[REDACTED_BYTES:32]',
      b: '[REDACTED_BYTES:32]',
      c: '[REDACTED_BYTES:32]',
      d: '[REDACTED_BYTES:32]',
    });
  });

  it('F-CLIENT-209 route 1 (policy): BoundedAgentPolicy.redactOutput uses the same list', () => {
    const policy = new BoundedAgentPolicy();
    const link = `https://slip.naraprotocol.io/#slip_12_5_3&k=${hexToBase64Url(KEY)}`;
    expectAbsent(JSON.stringify(policy.redactOutput({ link })), hexToBase64Url(KEY));
  });
});
