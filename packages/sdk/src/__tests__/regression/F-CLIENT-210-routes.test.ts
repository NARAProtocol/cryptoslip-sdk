// Fix group 1, lane D (run sdk-mcp-2026-11-22): the redactor leaves alone the public 64-hex values that the
// caller itself names (option publicHexValues), and nothing else. Routes of F-CLIENT-210: 18, and the SDK side
// of routes 1 to 4 (the MCP export that passes the option is lane E).
// No network, no real key: keys are generated at run time and hashes are keccak of labels. No 64-hex value is
// written into this file.
import { describe, expect, it } from 'vitest';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { inspect } from 'node:util';
import { randomBytes } from 'node:crypto';
import { keccak256, stringToHex, type Hex } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import {
  PAYMENT_RECEIPT_CSV_HEADER,
  createSignedPaymentReceipt,
  formatReceiptCsvRow,
  formatReceiptsCsv,
  renderPrintableReceiptHtml,
  verifyPaymentReceiptSignature,
  type PaymentReceiptBundleV1,
} from '../../receipts.js';
import {
  BoundedAgentPolicy,
  redactSecretsFromToolOutput,
  type RedactToolOutputOptions,
} from '../../policy.js';

const hashOf = (label: string): Hex => keccak256(stringToHex(label));

// Checks that a secret is absent without printing the secret or the text around it on failure.
const expectAbsent = (text: string, secret: string): void => {
  expect(text.includes(secret), `a secret of length ${secret.length} is still in the text`).toBe(false);
};
const csvCell = (row: string, column: string): string =>
  (row.match(/"(?:[^"]|"")*"/g) ?? [])[PAYMENT_RECEIPT_CSV_HEADER.split(',').indexOf(column)]?.slice(1, -1) ?? '';

async function makeReceipt(orderId?: string): Promise<PaymentReceiptBundleV1> {
  return createSignedPaymentReceipt({
    slipId: '901',
    txHash: hashOf(`lane-D-receipt-${orderId ?? 'plain'}`),
    blockNumber: 28_500_010,
    blockTimestamp: 1_795_000_200,
    settlementType: 'mint',
    asset: 'USDC',
    grossAmount: '1250000',
    feeAmount: '0',
    netAmount: '1250000',
    recipient: privateKeyToAccount(generatePrivateKey()).address,
    merchantLabel: 'Lane D Shop',
    ...(orderId ? { orderId } : {}),
    signer: privateKeyToAccount(generatePrivateKey()),
  });
}

describe('F-CLIENT-210 routes (SDK side): public values named by the caller survive redaction', () => {
  it('F-CLIENT-210 route 18: formatReceiptCsvRow, formatReceiptsCsv and renderPrintableReceiptHtml keep the transaction hash when the caller names it', async () => {
    const bundle = await makeReceipt();
    const second = await makeReceipt('second');
    const named = { publicHexValues: [bundle.txHash, second.txHash] };

    const row = redactSecretsFromToolOutput(formatReceiptCsvRow(bundle), named);
    expect(csvCell(row, 'TxHash')).toBe(bundle.txHash);
    const csv = redactSecretsFromToolOutput(formatReceiptsCsv([bundle, second]), named);
    expect(csv).toContain(bundle.txHash);
    expect(csv).toContain(second.txHash);
    const html = redactSecretsFromToolOutput(renderPrintableReceiptHtml(bundle), named);
    expect(html).toContain(`title="${bundle.txHash}"`);
    for (const text of [row, csv, html]) expect(text).not.toContain('[REDACTED');

    // The same through BoundedAgentPolicy.redactOutput, and a log line that names the hash.
    const policy = new BoundedAgentPolicy();
    const out = policy.redactOutput({ log: `Batch transaction ${bundle.txHash} reverted on Base.` }, named);
    expect(out.log).toBe(`Batch transaction ${bundle.txHash} reverted on Base.`);

    // Without the option nothing changes: the hash in the text is removed, as before this lane.
    expect(redactSecretsFromToolOutput(formatReceiptCsvRow(bundle))).not.toContain(bundle.txHash);
  });

  it('F-CLIENT-210 route 1 (SDK side): the TxHash column of an exported CSV row survives when the export names the hash', async () => {
    const bundle = await makeReceipt();
    const out = redactSecretsFromToolOutput(
      { bundle, csvRow: formatReceiptCsvRow(bundle) },
      { allowedPublicHashFields: ['txHash', 'orderDigest'], publicHexValues: [bundle.txHash] },
    );
    expect(csvCell(out.csvRow, 'TxHash')).toBe(bundle.txHash);
    expect(out.bundle.txHash).toBe(bundle.txHash);
  });

  it('F-CLIENT-210 route 2 (SDK side): the full hash in the title attribute of the printable HTML survives', async () => {
    const bundle = await makeReceipt();
    const out = redactSecretsFromToolOutput({ html: renderPrintableReceiptHtml(bundle) }, { publicHexValues: [bundle.txHash] });
    expect(out.html).toContain(`title="${bundle.txHash}"`);
    expect(out.html).not.toContain('[REDACTED');
  });

  it('F-CLIENT-210 route 3 (SDK side): a signed bundle with a 64-hex orderId still verifies after redaction when the caller names the order reference', async () => {
    const orderId = hashOf('lane-D-order').slice(2);
    const bundle = await makeReceipt(orderId);
    expect(await verifyPaymentReceiptSignature(bundle)).toBe(true);
    const named = redactSecretsFromToolOutput(
      { bundle },
      { allowedPublicHashFields: ['txHash', 'orderDigest'], publicHexValues: [bundle.txHash, orderId] },
    );
    expect(named.bundle.orderId).toBe(orderId);
    expect(await verifyPaymentReceiptSignature(named.bundle)).toBe(true);
    // Without naming it the order reference is removed, as before this lane, and the signature breaks.
    const unnamed = redactSecretsFromToolOutput({ bundle }, { allowedPublicHashFields: ['txHash', 'orderDigest'] });
    expect(unnamed.bundle.orderId).toBe('[REDACTED_SECRET]');
    expect(await verifyPaymentReceiptSignature(unnamed.bundle)).toBe(false);
  });

  it('F-CLIENT-210 route 4 (SDK side): the OrderId column of the CSV and the order row of the HTML survive when named', async () => {
    const orderId = hashOf('lane-D-order-4').slice(2);
    const bundle = await makeReceipt(orderId);
    const named = { publicHexValues: [bundle.txHash, orderId] };
    const row = redactSecretsFromToolOutput(formatReceiptCsvRow(bundle), named);
    expect(csvCell(row, 'OrderId')).toBe(orderId);
    const html = redactSecretsFromToolOutput(renderPrintableReceiptHtml(bundle), named);
    expect(html).toContain(`<span class="meta-val mono">${orderId}</span>`);
  });
});

describe('F-CLIENT-210: the publicHexValues option leaves exactly the named values alone', () => {
  const pub = hashOf('lane-D-public');
  const pubBare = pub.slice(2);
  const key = generatePrivateKey();
  const keyBare = key.slice(2);
  const other = hashOf('lane-D-not-named');

  it('F-CLIENT-210 option: matching ignores case and the 0x prefix, on both sides', () => {
    for (const name of [pub, pubBare, pub.toUpperCase().replace('0X', '0x'), pubBare.toUpperCase(), `0X${pubBare}`]) {
      for (const text of [pub, pubBare, pubBare.toUpperCase(), `0x${pubBare.toUpperCase()}`]) {
        expect(redactSecretsFromToolOutput(`tx ${text}.`, { publicHexValues: [name] })).toBe(`tx ${text}.`);
      }
    }
  });

  it('F-CLIENT-210 option: a 64-hex value that is not named is removed next to a named one, in a URL, a JSON string, an Error with a cause, a nested array and a Map', () => {
    const options: RedactToolOutputOptions = { publicHexValues: [pub] };
    const cause = new Error(`inner ${key}`);
    const input = {
      side: `${pub},${key}`,
      glued: `${pub} ${other}`,
      url: `https://basescan.org/tx/${pub}?k=${keyBare}#${other}`,
      json: JSON.stringify({ txHash: pub, privateKey: key, note: other }),
      err: new Error(`sent ${pub} with ${key}`, { cause }),
      nested: [[[`${pub}`, `${keyBare}`]], { deeper: [other] }],
      map: new Map<string, string>([
        [pub, other],
        [keyBare, pub],
      ]),
    };
    const out = redactSecretsFromToolOutput(input, options);
    const text = [
      JSON.stringify(out),
      inspect(out, { depth: 20 }),
      String(out.err),
      (out.err as Error).message,
      [...out.map.entries()].flat().join(' '),
    ].join('\n');
    expectAbsent(text, keyBare);
    expectAbsent(text.toLowerCase(), other.slice(2).toLowerCase());
    expect(out.side).toBe(`${pub},[REDACTED_SECRET]`);
    expect(out.glued).toBe(`${pub} [REDACTED_SECRET]`);
    expect(out.url).toContain(pub);
    expect((out.err as Error).message).toBe(`sent ${pub} with [REDACTED_SECRET]`);
    expect(out.map.get(pub)).toBe('[REDACTED_SECRET]');
    expect(out.map.get('[REDACTED_SECRET]')).toBe(pub);
  });

  it('F-CLIENT-210 option: a private key is still removed when the same output names public values, also under a secret field name or in a claim-key position', () => {
    const out = redactSecretsFromToolOutput(
      {
        txHash: pub,
        privateKey: key,
        // A caller that names the key by mistake still loses it where it sits as a key.
        claimKey: pub,
        link: `https://slip.naraprotocol.io/#startapp=slip_7_5_open_v33_k${pubBare}`,
        message: `paid ${pub} from ${key}`,
      },
      { publicHexValues: [pub] },
    );
    expect(out.privateKey).toBe('[REDACTED_SECRET]');
    expect(out.claimKey).toBe('[REDACTED_SECRET]');
    expect(out.link).toBe('https://slip.naraprotocol.io/#startapp=slip_7_5_open_v33_k[REDACTED_CLAIM_KEY]');
    expect(out.message).toBe(`paid ${pub} from [REDACTED_SECRET]`);
    expect(out.txHash).toBe(pub);
  });

  it('F-CLIENT-210 option: entries that are not 64-hex strings are ignored, and a malformed option never throws', () => {
    const text = `a ${pub} b`;
    const redacted = `a [REDACTED_SECRET] b`;
    expect(redactSecretsFromToolOutput(text, { publicHexValues: [pub.slice(0, 40), '', `${pubBare}0`] })).toBe(redacted);
    expect(redactSecretsFromToolOutput(text, { publicHexValues: [42 as unknown as string] })).toBe(redacted);
    expect(redactSecretsFromToolOutput(text, { publicHexValues: 'nonsense' as unknown as string[] })).toBe(redacted);
    expect(redactSecretsFromToolOutput(text, { publicHexValues: null as unknown as string[] })).toBe(redacted);
    expect(redactSecretsFromToolOutput(text, { publicHexValues: [pub, pub] })).toBe(text);
  });

  it('F-CLIENT-210 option: no SDK code path fills publicHexValues, so model-controlled input cannot reach it through the SDK', () => {
    const srcDir = fileURLToPath(new URL('../../', import.meta.url));
    const users: string[] = [];
    const walk = (dir: string): void => {
      for (const name of readdirSync(dir)) {
        const path = join(dir, name);
        if (statSync(path).isDirectory()) {
          if (name !== '__tests__') walk(path);
        } else if (name.endsWith('.ts') && readFileSync(path, 'utf8').includes('publicHexValues')) {
          users.push(name);
        }
      }
    };
    walk(srcDir);
    // Only the redactor defines and reads it. BoundedAgentPolicy.redactOutput forwards its caller's options
    // unchanged; no SDK function builds them from tool input.
    expect(users).toEqual(['policy.ts']);
  });
});

// ---------------------------------------------------------------------------------------------------------
// Byte-identity without the option: the redactor as it was at the baseline (policy.ts:524-646 at 92a50e3),
// copied here, against the current one, on generated outputs that hold only the forms the baseline knew.
// ---------------------------------------------------------------------------------------------------------

const BASELINE_SENSITIVE_FIELD_NAME_RE =
  /^(?:private[_-]?key|secret[_-]?key|claim[_-]?key|ephemeral[_-]?key|local[_-]?key|change[_-]?key|voice[_-]?key|seed|mnemonic|raw[_-]?secret)$/i;
const BASELINE_OUTBOUND = ['outboundSlipUrl', 'outboundLinks', 'outboundCsv', 'url', 'sovereignUrl'];

function baselineRedactString(input: string): string {
  return input
    .replace(/(_k)(?:0x)?[0-9a-fA-F]{64}/g, '$1[REDACTED_CLAIM_KEY]')
    .replace(/(_s)[0-9a-fA-F]{48}/g, '$1[REDACTED_SEAL]')
    .replace(/([&#?])(vk|en|code|seal)=[A-Za-z0-9_-]{4,}/g, '$1$2=[REDACTED]')
    .replace(/(^|[^0-9a-fA-F])((?:0x)?[0-9a-fA-F]{64})(?![0-9a-fA-F])/g, '$1[REDACTED_SECRET]');
}

function baselineRedact<T>(value: T, options?: RedactToolOutputOptions): T {
  const seen = new WeakSet<object>();
  const allowOutbound = Boolean(options?.allowOutboundSlipLink);
  const outboundFields = new Set<string>(options?.outboundFields ?? BASELINE_OUTBOUND);
  const publicHashFields = new Set<string>(options?.allowedPublicHashFields ?? []);
  const visit = (node: unknown, fieldName?: string): unknown => {
    if (node === null || node === undefined) return node;
    if (typeof node === 'string') {
      if (fieldName && BASELINE_SENSITIVE_FIELD_NAME_RE.test(fieldName)) return '[REDACTED_SECRET]';
      if (allowOutbound && fieldName && outboundFields.has(fieldName)) return node;
      if (fieldName && publicHashFields.has(fieldName) && /^0x[0-9a-fA-F]{64}$/.test(node)) return node;
      return baselineRedactString(node);
    }
    if (typeof node === 'bigint' || typeof node === 'number' || typeof node === 'boolean') return node;
    if (typeof node !== 'object') return node;
    if (seen.has(node)) return '[CIRCULAR]';
    seen.add(node);
    if (node instanceof Error) {
      const cleanErr = new Error(baselineRedactString(node.message));
      cleanErr.name = node.name;
      delete cleanErr.stack;
      return cleanErr;
    }
    if (node instanceof Uint8Array) return `[REDACTED_BYTES:${node.byteLength}]`;
    if (Array.isArray(node)) {
      const preserveOutboundItems = Boolean(allowOutbound && fieldName && outboundFields.has(fieldName));
      const preserveHashItems = Boolean(fieldName && publicHashFields.has(fieldName));
      return node.map((item) => {
        if (preserveOutboundItems && typeof item === 'string') return item;
        return visit(item, preserveOutboundItems || preserveHashItems ? fieldName : undefined);
      });
    }
    if (node instanceof Map) {
      const nextMap = new Map<unknown, unknown>();
      for (const [k, v] of node.entries()) {
        const cleanKey = typeof k === 'string' ? baselineRedactString(k) : visit(k);
        nextMap.set(cleanKey, visit(v, typeof k === 'string' ? k : undefined));
      }
      return nextMap;
    }
    if (node instanceof Set) {
      const nextSet = new Set<unknown>();
      for (const item of node.values()) nextSet.add(visit(item));
      return nextSet;
    }
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      out[k] = BASELINE_SENSITIVE_FIELD_NAME_RE.test(k) ? '[REDACTED_SECRET]' : visit(v, k);
    }
    return out;
  };
  return visit(value) as T;
}

describe('F-CLIENT-210: without the option the redactor gives the same bytes as before this lane', () => {
  // A small seeded generator, so every run checks the same outputs.
  let seed = 0x2b1d_7a43;
  const next = (): number => {
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const pick = <T,>(items: readonly T[]): T => items[Math.floor(next() * items.length)]!;
  const hex = (chars: number): string => Array.from({ length: chars }, () => pick([...'0123456789abcdefABCDEF'])).join('');
  const b64 = (chars: number): string =>
    Array.from({ length: chars }, () => pick([...'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'])).join('');

  const piece = (): string =>
    pick([
      () => `https://slip.naraprotocol.io/#startapp=slip_${1 + Math.floor(next() * 999)}_5_open_v33_k${hex(64)}`,
      () => `https://cryptoslip.eth.limo/#startapp=slip_7_5_open_v33_k0x${hex(64)}&vk=${b64(43)}`,
      () => `#startapp=slip_7_5_open_v33_s${hex(48)}&seal=${b64(76)}`,
      () => `#startapp=slip_7_5_code_v33&code=${b64(4)}-${b64(4)}-${b64(4)}`,
      () => `?en=${b64(30)}`,
      () => `0x${hex(64)}`,
      () => hex(64),
      () => `0x${hex(130)}`,
      () => `0x${hex(40)}`,
      () => `${Math.floor(next() * 1e9)}`,
      () => pick(['pay', 'the', 'ready', 'for', 'you', 'amount', 'done', 'USDC', 'reverted on Base.']),
      () => '{"a":1,"b":[2,3]}',
    ])();
  const text = (): string =>
    Array.from({ length: 1 + Math.floor(next() * 6) }, () => piece()).join(pick([' ', ', ', '\n', '"', ': ', ' / ', ' (']));
  const value = (depth: number): unknown => {
    const r = next();
    if (depth > 3 || r < 0.35) return text();
    if (r < 0.45) return Math.floor(next() * 1e6);
    if (r < 0.5) return new Error(text());
    if (r < 0.6) return Array.from({ length: 1 + Math.floor(next() * 3) }, () => value(depth + 1));
    if (r < 0.65) return new Map([[text(), value(depth + 1)]]);
    if (r < 0.7) return new Set([text()]);
    if (r < 0.75) return new Uint8Array([1, 2, 3]);
    const keys = ['status', 'txHash', 'txHashes', 'claimKey', 'privateKey', 'url', 'outboundSlipUrl', 'note', 'message', 'outboundLinks', 'orderDigest'];
    const obj: Record<string, unknown> = {};
    for (let i = 0; i < 1 + Math.floor(next() * 4); i += 1) obj[pick(keys)] = value(depth + 1);
    return obj;
  };
  const optionSets: Array<RedactToolOutputOptions | undefined> = [
    undefined,
    {},
    { allowedPublicHashFields: ['txHash', 'orderDigest'] },
    { allowOutboundSlipLink: true },
    { allowOutboundSlipLink: true, outboundFields: ['outboundLinks', 'url'], allowedPublicHashFields: ['txHashes', 'txHash'] },
    { publicHexValues: [] },
  ];

  it('F-CLIENT-210 byte-identity: 600 generated outputs with only baseline forms give the same result as the baseline redactor', () => {
    const show = (v: unknown): string => inspect(v, { depth: 30, breakLength: Infinity });
    let compared = 0;
    for (let i = 0; i < 100; i += 1) {
      const input = value(0);
      for (const options of optionSets) {
        expect(show(redactSecretsFromToolOutput(input, options))).toBe(show(baselineRedact(input, options)));
        compared += 1;
      }
    }
    expect(compared).toBe(600);
  });

  it('F-CLIENT-210 byte-identity: a random unnamed hash next to a named one is the only change the option makes', () => {
    const named = `0x${randomBytes(32).toString('hex')}`;
    const input = { log: `tx ${named} and ${`0x${randomBytes(32).toString('hex')}`}` };
    const withOption = redactSecretsFromToolOutput(input, { publicHexValues: [named] });
    const without = redactSecretsFromToolOutput(input);
    expect(without.log).toBe(baselineRedact(input).log);
    expect(withOption.log).toBe(without.log.replace('[REDACTED_SECRET]', named));
  });
});
