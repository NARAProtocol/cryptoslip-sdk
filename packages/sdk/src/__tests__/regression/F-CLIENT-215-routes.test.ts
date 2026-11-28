// Route tests for F-CLIENT-215 (run sdk-mcp-2026-11-22, fix group 1, lane A).
//
// The record: keepSlip, splitAndPay and combineSlips made a new claim or change key and handed it back only in
// the return value, so any transport error after the permit left the process dropped the only copy. The
// correction (plan section 3.1 A, items 5 to 7): every failure after the permit was handed to the transport is
// an OperationOutcomeUnknownError that carries the new key (non-enumerable), the slip id and
// definitePreBroadcast; combineSlips has a hook per batch. Route 34: definitePreBroadcast is true only where
// nothing can have been sent (no tier tried, or the relay's JSON says preBroadcast: true).
//
// Every relay, bundler, wallet and chain here is a mock; keys are generated at run time and never printed.

import { decodeFunctionData, type Hex } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { base } from 'viem/chains';
import { describe, expect, it } from 'vitest';
import { CRYPTO_SLIP_VAULT_V32_ABI } from '../../abi.js';
import { ASSETS, deriveSplitChangeSlipKey, type SdkAssetSymbol, type VaultTag } from '../../index.js';
import { combineSlips, keepSlip, OperationOutcomeUnknownError, splitAndPay } from '../../operations.js';
import {
  executeGaslessTransport,
  MIN_SELF_GAS_BALANCE_WEI,
  PaymasterPendingError,
  RelayRejectedError,
  RelayUnavailableError,
} from '../../paymaster.js';
import {
  CHAIN_TS,
  channelsThatPrint,
  hashOf,
  MERCHANT,
  opsPublicClient,
  reachableKeyAddresses,
  scriptedBundler,
  scriptedRelay,
  type ChainSlip,
  type RelayAnswer,
} from './laneA-mocks.js';

type Op = 'keep' | 'split' | 'combine';
const OPS: readonly Op[] = ['keep', 'split', 'combine'];
const TWO_GATEWAYS = ['https://relay-a.invalid', 'https://relay-b.invalid'];

const AMOUNTS: Record<SdkAssetSymbol, bigint> = {
  USDC: 1_000_000n,
  cbBTC: 100_000n,
  NARA: 10n ** 18n,
  ETH: 10n ** 15n,
};

interface OpFixture {
  vault: VaultTag;
  holderKeys: Hex[];
  slipIds: bigint[];
  call: (extra?: Record<string, unknown>) => Promise<unknown>;
}

function makeOp(
  op: Op,
  opts: { vault?: VaultTag; asset?: SdkAssetSymbol; usdcBalance?: bigint; ethBalance?: bigint; slips?: Partial<ChainSlip> } = {},
): OpFixture {
  const vault = opts.vault ?? 'v33';
  const asset = opts.asset ?? 'USDC';
  const amount = AMOUNTS[asset];
  const creator = privateKeyToAccount(generatePrivateKey()).address;
  const holderKeys = (op === 'combine' ? [0, 1] : [0]).map(() => generatePrivateKey());
  const slipIds = holderKeys.map((_k, i) => BigInt(40 + i));
  const slips = new Map<bigint, ChainSlip>(
    holderKeys.map((k, i) => [
      slipIds[i]!,
      {
        amount,
        asset: ASSETS[asset].address,
        creator,
        claimSigner: privateKeyToAccount(k).address,
        ...opts.slips,
      },
    ]),
  );
  const publicClient = opsPublicClient({
    vault,
    slips,
    ...(opts.usdcBalance !== undefined ? { usdcBalance: opts.usdcBalance } : {}),
    ...(opts.ethBalance !== undefined ? { ethBalance: opts.ethBalance } : {}),
  });
  const common = { publicClient, vault, chainTimestampSec: CHAIN_TS };
  const call = (extra: Record<string, unknown> = {}): Promise<unknown> => {
    if (op === 'keep') {
      return keepSlip({ ...common, slipId: slipIds[0]!, claimSigner: holderKeys[0]!, ...extra } as Parameters<typeof keepSlip>[0]);
    }
    if (op === 'split') {
      return splitAndPay({
        ...common,
        slipId: slipIds[0]!,
        claimSigner: holderKeys[0]!,
        paymentAmount: (amount * 4n) / 10n,
        merchant: MERCHANT,
        ...extra,
      } as Parameters<typeof splitAndPay>[0]);
    }
    return combineSlips({
      ...common,
      slips: slipIds.map((slipId, i) => ({ slipId, claimSigner: holderKeys[i]! })),
      ...extra,
    } as Parameters<typeof combineSlips>[0]);
  };
  return { vault, holderKeys, slipIds, call };
}

async function settle(p: Promise<unknown>): Promise<{ result?: unknown; error?: unknown }> {
  try {
    return { result: await p };
  } catch (error) {
    return { error };
  }
}

/** The error is an OperationOutcomeUnknownError and the caller can reach the key of `signer` through it. */
function expectKeyOnError(error: unknown, signer: string | null | undefined): OperationOutcomeUnknownError {
  expect(error).toBeInstanceOf(OperationOutcomeUnknownError);
  const e = error as OperationOutcomeUnknownError;
  expect(signer, 'the operation sent no new signer').toBeTruthy();
  expect(e.newSigner.toLowerCase()).toBe(signer!.toLowerCase());
  expect(e.newPrivateKey).toBeDefined();
  expect(privateKeyToAccount(e.newPrivateKey!).address.toLowerCase()).toBe(signer!.toLowerCase());
  expect(reachableKeyAddresses(e).has(signer!.toLowerCase()), 'new key not reachable from the error').toBe(true);
  return e;
}

/** The error does not claim that nothing was sent. */
function expectOutcomeUnknown(e: OperationOutcomeUnknownError): void {
  expect(e.definitePreBroadcast).toBe(false);
  expect(e.message).not.toMatch(/nothing was sent/i);
  expect(e.message).toMatch(/may already be on chain/);
}

const relayOk = (n: number): RelayAnswer => ({ status: 200, body: { ok: true, txHash: hashOf(`relay-ok-${n}`) } });
const json = (status: number, body: Record<string, unknown>): RelayAnswer => ({ status, body });

/** A wallet client that records the call data and then throws, as after an ambiguous send. */
function recordingThrowingWallet(key: Hex, calls: Hex[]) {
  return {
    account: privateKeyToAccount(key),
    chain: base,
    sendTransaction: async (tx: { data: Hex }) => {
      calls.push(tx.data);
      throw new Error('HTTP request timed out after the node accepted the raw transaction (mock)');
    },
  };
}

/** The new signer named in an acceptWithPermit, splitAndPayWithPermit or rearrangeAndPayWithPermits call. */
function signerInCall(data: Hex): string {
  const d = decodeFunctionData({ abi: CRYPTO_SLIP_VAULT_V32_ABI, data });
  const args = d.args as readonly unknown[];
  if (d.functionName === 'acceptWithPermit') return args[1] as string;
  if (d.functionName === 'splitAndPayWithPermit') return args[4] as string;
  if (d.functionName === 'rearrangeAndPayWithPermits') return args[5] as string;
  throw new Error(`unexpected call ${d.functionName}`);
}

describe('F-CLIENT-215: relay tier failures after the permit left the process', () => {
  const maybeSent: Array<[string, RelayAnswer, number]> = [
    ['HTTP 502 JSON', json(502, { ok: false, error: 'upstream timeout after broadcast' }), 2],
    ['HTTP 500 JSON', json(500, { ok: false, error: 'Relay unavailable' }), 2],
    ['the 18 s client abort', { network: 'abort' }, 2],
  ];
  for (const op of OPS) {
    const route = op === 'keep' ? 1 : op === 'split' ? 2 : 3;
    it.each(maybeSent)(`F-CLIENT-215 route ${route}: ${op}, mode human, relay answers %s after it got the permit; the key is on the error`, async (_l, answer, hitsExpected) => {
      const f = makeOp(op);
      const relay = scriptedRelay(() => answer, { gateways: TWO_GATEWAYS });
      const { error } = await settle(f.call({ mode: 'human', relayClient: relay.client }));
      expect(relay.hits).toHaveLength(hitsExpected);
      const e = expectKeyOnError(error, relay.hits[0]!.newSigner);
      expectOutcomeUnknown(e);
      expect(e.slipId).toBe(f.slipIds[0]);
      expect(e.cause).toBeInstanceOf(RelayUnavailableError);
    });
  }

  it.each(OPS)('F-CLIENT-215 route 4: %s, relay refuses with 409 "Pending" after it got the open permit; the key is on the error', async (op) => {
    const f = makeOp(op);
    const relay = scriptedRelay(() => json(409, { ok: false, error: 'Pending relay transaction for this slip' }));
    const { error } = await settle(f.call({ mode: 'human', relayClient: relay.client }));
    expect(relay.hits).toHaveLength(1);
    const e = expectKeyOnError(error, relay.hits[0]!.newSigner);
    expectOutcomeUnknown(e);
    expect(e.cause).toBeInstanceOf(RelayRejectedError);
  });

  it.each(OPS)('F-CLIENT-215 route 5: %s, relay answers the generic 503 "Relay unavailable" with no preBroadcast field; the key is on the error and the flag is false', async (op) => {
    const f = makeOp(op);
    const relay = scriptedRelay(() => json(503, { ok: false, error: 'Relay unavailable' }), { gateways: TWO_GATEWAYS });
    const { error } = await settle(f.call({ mode: 'human', relayClient: relay.client }));
    expect(relay.hits).toHaveLength(2);
    const e = expectKeyOnError(error, relay.hits[0]!.newSigner);
    expectOutcomeUnknown(e);
    expect((e.cause as RelayUnavailableError).definitePreBroadcast).toBe(false);
  });

  it.each(OPS)('F-CLIENT-215 route 6: %s, relay answers 200 { ok: true, pending: true } with no txHash; the key is on the error', async (op) => {
    const f = makeOp(op);
    const relay = scriptedRelay(() => json(200, { ok: true, pending: true }));
    const { error } = await settle(f.call({ mode: 'human', relayClient: relay.client }));
    const e = expectKeyOnError(error, relay.hits[0]!.newSigner);
    expectOutcomeUnknown(e);
  });

  it.each(OPS)('F-CLIENT-215 route 7: %s, gateway 1 answers 502 after it got the permit, gateway 2 refuses with 400 preBroadcast; the key is on the error and the flag is false', async (op) => {
    const f = makeOp(op);
    const relay = scriptedRelay(
      (n) =>
        n === 0
          ? json(502, { ok: false, error: 'bad gateway' })
          : json(400, { ok: false, error: 'would fail on-chain: InvalidSlipStatus', preBroadcast: true }),
      { gateways: TWO_GATEWAYS },
    );
    const { error } = await settle(f.call({ mode: 'human', relayClient: relay.client }));
    expect(relay.hits).toHaveLength(2);
    const e = expectKeyOnError(error, relay.hits[0]!.newSigner);
    expectOutcomeUnknown(e);
    // Gateway 2's own "not sent" cannot speak for gateway 1.
    expect((e.cause as RelayRejectedError).definitePreBroadcast).toBe(false);
  });

  it.each(OPS)('F-CLIENT-215 route 8: %s, relay maybe sent, then the paymaster tier resubmits and its operation reverts; the key is on the error', async (op) => {
    const f = makeOp(op, { usdcBalance: 50_000_000n });
    const relay = scriptedRelay(() => json(502, { ok: false, error: 'bad gateway' }));
    const bundler = scriptedBundler('reverted');
    try {
      const { error } = await settle(
        f.call({
          mode: 'human',
          relayClient: relay.client,
          paymasterSignerKey: generatePrivateKey(),
          bundlerUrls: ['https://bundler-a.invalid/rpc'],
          bundlerFetch: bundler.bundlerFetch,
        }),
      );
      expect(bundler.sent()).toBe(1);
      const e = expectKeyOnError(error, relay.hits[0]!.newSigner);
      expectOutcomeUnknown(e);
    } finally {
      bundler.restore();
    }
  });
});

describe('F-CLIENT-215: paymaster and direct tiers', () => {
  it.each(OPS)('F-CLIENT-215 route 9: %s, agent mode with paymasterSignerKey, the UserOperation is still pending after the poll window; the key is on the error', async (op) => {
    const f = makeOp(op, { usdcBalance: 50_000_000n });
    const bundler = scriptedBundler('pending');
    try {
      const { error } = await settle(
        f.call({
          mode: 'agent',
          paymasterSignerKey: generatePrivateKey(),
          bundlerUrls: ['https://bundler-a.invalid/rpc'],
          bundlerFetch: bundler.bundlerFetch,
        }),
      );
      expect(bundler.sent()).toBe(1);
      expect(error).toBeInstanceOf(OperationOutcomeUnknownError);
      const e = error as OperationOutcomeUnknownError;
      expect(e.cause).toBeInstanceOf(PaymasterPendingError);
      expectKeyOnError(e, e.newSigner);
      expectOutcomeUnknown(e);
    } finally {
      bundler.restore();
    }
  });

  it.each(OPS)('F-CLIENT-215 route 10: %s, the bundler took the UserOperation but its answer was lost; the key is on the error', async (op) => {
    const f = makeOp(op, { usdcBalance: 50_000_000n });
    const bundler = scriptedBundler('answer-lost');
    try {
      const { error } = await settle(
        f.call({
          mode: 'agent',
          paymasterSignerKey: generatePrivateKey(),
          bundlerUrls: ['https://bundler-a.invalid/rpc'],
          bundlerFetch: bundler.bundlerFetch,
        }),
      );
      expect(bundler.sent()).toBe(1);
      expect(error).toBeInstanceOf(OperationOutcomeUnknownError);
      const e = error as OperationOutcomeUnknownError;
      expectKeyOnError(e, e.newSigner);
      expectOutcomeUnknown(e);
    } finally {
      bundler.restore();
    }
  });

  it.each(OPS)('F-CLIENT-215 route 11: %s, README recipe plus only a walletClient, sendTransaction throws after the node took the transaction; the key is on the error', async (op) => {
    const f = makeOp(op, { ethBalance: 10n ** 18n });
    const calls: Hex[] = [];
    const { error } = await settle(f.call({ walletClient: recordingThrowingWallet(generatePrivateKey(), calls) }));
    expect(calls).toHaveLength(1);
    const e = expectKeyOnError(error, signerInCall(calls[0]!));
    expectOutcomeUnknown(e);
  });

  it.each(OPS)('F-CLIENT-215 route 12: %s, a directBroadcast callback throws after it forwarded the transaction; the key is on the error', async (op) => {
    const f = makeOp(op);
    const calls: Hex[] = [];
    const { error } = await settle(
      f.call({
        directBroadcast: async (call: { data: Hex }) => {
          calls.push(call.data);
          throw new Error('socket hang up');
        },
      }),
    );
    expect(calls).toHaveLength(1);
    const e = expectKeyOnError(error, signerInCall(calls[0]!));
    expectOutcomeUnknown(e);
  });
});

describe('F-CLIENT-215: the key reaches the caller before the first send', () => {
  it.each(OPS)('F-CLIENT-215 route 13: %s, the onBeforeBroadcast hook holds the key of the signer the relay receives before the request leaves (a crash or abort during the wait loses nothing)', async (op) => {
    const f = makeOp(op);
    const hooked: Array<{ signer: string; key: Hex | undefined }> = [];
    let hookedWhenSent: number | null = null;
    // A relay that never answers: the call is abandoned, as by a serverless time limit.
    const relay = scriptedRelay(() => {
      hookedWhenSent = hooked.length;
      return { network: 'abort' };
    });
    const hook = (x: Record<string, unknown>): void => {
      const key = (x.newClaimPrivateKey ?? x.newChangePrivateKey) as Hex | undefined;
      hooked.push({ signer: String(x.newClaimSigner ?? x.newChangeSigner), key });
    };
    await settle(f.call({ mode: 'human', relayClient: relay.client, onBeforeBroadcast: hook }));
    expect(hookedWhenSent).toBe(1);
    expect(hooked[0]!.signer.toLowerCase()).toBe(relay.hits[0]!.newSigner!.toLowerCase());
    expect(privateKeyToAccount(hooked[0]!.key!).address.toLowerCase()).toBe(hooked[0]!.signer.toLowerCase());
  });

  it('F-CLIENT-215 route 15: combineSlips with recoveryMasterKey whose derived change address is forbidden falls back to a random key, and the hook says so before the send', async () => {
    const master = generatePrivateKey();
    const anchor = 40n;
    const derivedAddr = privateKeyToAccount(deriveSplitChangeSlipKey(master, 'v33', anchor)).address;
    // The derived address is the creator of the slips, so it is forbidden as the change signer.
    const f = makeOp('combine', { slips: { creator: derivedAddr } });
    const sources: Array<string | null> = [];
    const relay = scriptedRelay(() => json(502, { ok: false, error: 'bad gateway' }));
    const { error } = await settle(
      f.call({
        mode: 'human',
        relayClient: relay.client,
        recoveryMasterKey: master,
        onBeforeBroadcast: (b: { changeKeySource: string | null; newChangeSigner: string }) => {
          sources.push(b.changeKeySource);
          expect(relay.hits).toHaveLength(0);
        },
      }),
    );
    expect(sources).toEqual(['random_after_collision']);
    const e = expectKeyOnError(error, relay.hits[0]!.newSigner);
    expect(e.newSigner.toLowerCase()).not.toBe(derivedAddr.toLowerCase());
  });

  it('F-CLIENT-215 route 15: combineSlips with recoveryMasterKey and no collision reports a derived key, and the result says so too', async () => {
    const master = generatePrivateKey();
    const f = makeOp('combine');
    const sources: Array<string | null> = [];
    const relay = scriptedRelay((n) => relayOk(n));
    const { result } = await settle(
      f.call({
        mode: 'human',
        relayClient: relay.client,
        recoveryMasterKey: master,
        onBeforeBroadcast: (b: { changeKeySource: string | null }) => {
          sources.push(b.changeKeySource);
        },
      }),
    );
    expect(sources).toEqual(['derived']);
    const r = result as { executedBatches: Array<{ changeKeySource?: string; newChangePrivateKey?: Hex }> };
    expect(r.executedBatches[0]!.changeKeySource).toBe('derived');
    expect(r.executedBatches[0]!.newChangePrivateKey).toBe(deriveSplitChangeSlipKey(master, 'v33', 40n));
  });

  it.each(OPS)('F-CLIENT-215 route 16: %s, a failed first call hands its key back, so a retry does not leave the first permit pointing at a dropped key', async (op) => {
    const f = makeOp(op);
    const relay = scriptedRelay(() => json(502, { ok: false, error: 'bad gateway' }));
    const first = await settle(f.call({ mode: 'human', relayClient: relay.client }));
    const second = await settle(f.call({ mode: 'human', relayClient: relay.client }));
    expect(relay.hits).toHaveLength(2);
    // Two different permits went out (same nonce); the caller holds the key of each.
    expectKeyOnError(first.error, relay.hits[0]!.newSigner);
    expectKeyOnError(second.error, relay.hits[1]!.newSigner);
  });

  it.each(OPS)('F-CLIENT-215 route 29: %s with a ttlSeconds of ten years; the long-lived open permit still names a key the caller holds', async (op) => {
    const f = makeOp(op);
    const ttl = 10 * 365 * 24 * 3600;
    const deadlines: bigint[] = [];
    const relay = scriptedRelay((_n, body) => {
      deadlines.push(BigInt(String(body.deadline)));
      return json(502, { ok: false, error: 'bad gateway' });
    });
    const { error } = await settle(f.call({ mode: 'human', relayClient: relay.client, ttlSeconds: ttl }));
    expect(deadlines[0]! >= BigInt(CHAIN_TS + ttl - 60)).toBe(true);
    expectKeyOnError(error, relay.hits[0]!.newSigner);
  });
});

describe('F-CLIENT-215: vaults, assets and settings', () => {
  const matrix = (['v33', 'v32'] as const).flatMap((vault) =>
    (Object.keys(AMOUNTS) as SdkAssetSymbol[]).flatMap((asset) => OPS.map((op) => [vault, asset, op] as const)),
  );
  it.each(matrix)('F-CLIENT-215 routes 30 and 31: vault %s, asset %s, %s, relay 502 after the permit left; the key is on the error', async (vault, asset, op) => {
    const f = makeOp(op, { vault, asset });
    const relay = scriptedRelay(() => json(502, { ok: false, error: 'bad gateway' }));
    const { error } = await settle(f.call({ mode: 'human', relayClient: relay.client }));
    expect(relay.hits).toHaveLength(1);
    const e = expectKeyOnError(error, relay.hits[0]!.newSigner);
    expect(e.vault).toBe(vault);
  });

  const settings: Array<[string, Record<string, unknown>]> = [
    ['mode partner', { mode: 'partner' }],
    ['a partnerKey and no mode', { partnerKey: 'partner-test-key' }],
    ['telegramInitData and no mode', { telegramInitData: 'query_id=1&user=%7B%22id%22%3A1%7D&hash=abc' }],
    ['allowHumanRelayInAgentMode', { mode: 'agent', allowHumanRelayInAgentMode: true }],
  ];
  for (const op of OPS) {
    it.each(settings)(`F-CLIENT-215 route 32: ${op} with %s opens the relay tier; a relay 502 leaves the key on the error`, async (_l, extra) => {
      const f = makeOp(op);
      const relay = scriptedRelay(() => json(502, { ok: false, error: 'bad gateway' }));
      const { error } = await settle(f.call({ relayClient: relay.client, ...extra }));
      expect(relay.hits).toHaveLength(1);
      expectKeyOnError(error, relay.hits[0]!.newSigner);
    });
  }

  it('F-CLIENT-215 route 32: keepSlip with only isBootKeep (the MCP boot keep) reaches the relay in agent mode; a relay 502 leaves the key on the error', async () => {
    const f = makeOp('keep');
    const relay = scriptedRelay(() => json(502, { ok: false, error: 'bad gateway' }));
    const { error } = await settle(f.call({ relayClient: relay.client, isBootKeep: true }));
    expect(relay.hits.map((h) => h.path)).toEqual(['/api/relay/accept']);
    expectKeyOnError(error, relay.hits[0]!.newSigner);
  });
});

describe('F-CLIENT-215 route 34: definitePreBroadcast is true only where nothing can have been sent', () => {
  const unknownClasses: Array<[string, RelayAnswer]> = [
    ['an HTML 500 page', { status: 500, text: '<html>500 Internal Server Error</html>', contentType: 'text/html' }],
    ['an HTML 502 page', { status: 502, text: '<html>502 Bad Gateway</html>', contentType: 'text/html' }],
    ['an HTML 503 page', { status: 503, text: '<html>503</html>', contentType: 'text/html; charset=utf-8' }],
    ['a plain-text 200', { status: 200, text: 'ok', contentType: 'text/plain' }],
    ['JSON 404', json(404, { ok: false, error: 'Not found' })],
    ['JSON 405', json(405, { ok: false, error: 'Method not allowed' })],
    ['JSON 408', json(408, { ok: false, error: 'Request timeout' })],
    ['JSON 429', json(429, { ok: false, error: 'Too many requests' })],
    ['JSON 503 without pending', json(503, { ok: false, error: 'Relay unavailable' })],
  ];

  it.each(unknownClasses)('F-CLIENT-215 route 34: the relay client reports %s as outcome unknown, and still tries the second gateway', async (_l, answer) => {
    const relay = scriptedRelay(() => answer, { gateways: TWO_GATEWAYS });
    const err = await relay.client.postRelay('/api/relay/accept', { slipId: '1' }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(RelayUnavailableError);
    expect((err as RelayUnavailableError).definitePreBroadcast).toBe(false);
    // The failover order did not change: both gateways were asked.
    expect(relay.hits).toHaveLength(2);
  });

  it('F-CLIENT-215 + Task 93 §4.1: JSON 451 is strictly FINAL (never fails over) and stays outcome unknown without preBroadcast:true', async () => {
    const answer = json(451, { ok: false, error: 'Unavailable for legal reasons' });
    const relay = scriptedRelay(() => answer, { gateways: TWO_GATEWAYS });
    const err = await relay.client.postRelay('/api/relay/accept', { slipId: '1' }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(RelayRejectedError);
    expect((err as RelayRejectedError).definitePreBroadcast).toBe(false);
    expect(relay.hits).toHaveLength(1);
    for (const op of OPS) {
      const f = makeOp(op);
      const r2 = scriptedRelay(() => answer, { gateways: TWO_GATEWAYS });
      const { error } = await settle(f.call({ mode: 'human', relayClient: r2.client }));
      expect(r2.hits).toHaveLength(1);
      const e = expectKeyOnError(error, r2.hits[0]!.newSigner);
      expectOutcomeUnknown(e);
    }
  });

  for (const op of OPS) {
    it.each(unknownClasses)(`F-CLIENT-215 route 34: ${op}, both gateways answer %s; the error does not say that nothing was sent, and the key is on it`, async (_l, answer) => {
      const f = makeOp(op);
      const relay = scriptedRelay(() => answer, { gateways: TWO_GATEWAYS });
      const { error } = await settle(f.call({ mode: 'human', relayClient: relay.client }));
      expect(relay.hits).toHaveLength(2);
      const e = expectKeyOnError(error, relay.hits[0]!.newSigner);
      expectOutcomeUnknown(e);
    });
  }

  it.each(OPS)('F-CLIENT-215 route 34: %s, both gateways answer JSON 503 with preBroadcast: true; the error says nothing was sent and still carries the key', async (op) => {
    const f = makeOp(op);
    const relay = scriptedRelay(() => json(503, { ok: false, error: 'Relay wallet out of gas', preBroadcast: true }), {
      gateways: TWO_GATEWAYS,
    });
    const { error } = await settle(f.call({ mode: 'human', relayClient: relay.client }));
    expect(relay.hits).toHaveLength(2);
    const e = expectKeyOnError(error, relay.hits[0]!.newSigner);
    expect(e.definitePreBroadcast).toBe(true);
    expect(e.message).toMatch(/nothing was sent/);
  });

  it.each(OPS)('F-CLIENT-215 route 34: %s, the relay refuses with JSON 400 preBroadcast: true; the error says nothing was sent', async (op) => {
    const f = makeOp(op);
    const relay = scriptedRelay(() => json(400, { ok: false, error: 'Deadline too close', preBroadcast: true }));
    const { error } = await settle(f.call({ mode: 'human', relayClient: relay.client }));
    const e = expectKeyOnError(error, relay.hits[0]!.newSigner);
    expect(e.definitePreBroadcast).toBe(true);
    expect((e.cause as RelayRejectedError).definitePreBroadcast).toBe(true);
  });

  it('F-CLIENT-215 route 34: gateway 1 maybe sent (JSON 500, no preBroadcast), gateway 2 says preBroadcast: true; the error is outcome unknown', async () => {
    const f = makeOp('keep');
    const relay = scriptedRelay(
      (n) => (n === 0 ? json(500, { ok: false, error: 'boom' }) : json(503, { ok: false, error: 'x', preBroadcast: true })),
      { gateways: TWO_GATEWAYS },
    );
    const { error } = await settle(f.call({ mode: 'human', relayClient: relay.client }));
    const e = expectKeyOnError(error, relay.hits[0]!.newSigner);
    expectOutcomeUnknown(e);
    expect((e.cause as RelayUnavailableError).definitePreBroadcast).toBe(false);
  });

  it('F-CLIENT-215 route 34: relay says preBroadcast: true, then the direct tier sends and throws; the error is outcome unknown', async () => {
    const f = makeOp('keep', { ethBalance: 10n ** 18n });
    const relay = scriptedRelay(() => json(503, { ok: false, error: 'x', preBroadcast: true }));
    const calls: Hex[] = [];
    const { error } = await settle(
      f.call({ mode: 'human', relayClient: relay.client, walletClient: recordingThrowingWallet(generatePrivateKey(), calls) }),
    );
    expect(calls).toHaveLength(1);
    const e = expectKeyOnError(error, relay.hits[0]!.newSigner);
    expectOutcomeUnknown(e);
  });

  it.each(OPS)('F-CLIENT-215 route 34: %s, the request never left the machine (agent mode, no tier available); the error says nothing was sent and carries the key', async (op) => {
    const f = makeOp(op);
    const { error } = await settle(f.call({ mode: 'agent' }));
    expect(error).toBeInstanceOf(OperationOutcomeUnknownError);
    const e = error as OperationOutcomeUnknownError;
    expect(e.definitePreBroadcast).toBe(true);
    expect(e.message).toMatch(/nothing was sent/);
    expectKeyOnError(e, e.newSigner);
  });

  it('F-CLIENT-215 route 34: the direct tier is skipped for too little ETH, so nothing left the machine; the flag is true', async () => {
    const f = makeOp('split', { ethBalance: MIN_SELF_GAS_BALANCE_WEI - 1n });
    const calls: Hex[] = [];
    const { error } = await settle(f.call({ walletClient: recordingThrowingWallet(generatePrivateKey(), calls) }));
    expect(calls).toHaveLength(0);
    expect((error as OperationOutcomeUnknownError).definitePreBroadcast).toBe(true);
  });

  it('F-CLIENT-215 route 34: executeGaslessTransport calls onSendNotSent only for a relay answer with preBroadcast: true', async () => {
    const events: string[] = [];
    const run = async (answer: RelayAnswer) => {
      const relay = scriptedRelay(() => answer);
      await executeGaslessTransport({
        mode: 'human',
        relayClient: relay.client,
        relayPath: '/api/relay/accept',
        relayBody: { slipId: '1' },
        calls: [],
        publicClient: opsPublicClient({ vault: 'v33', slips: new Map() }),
        onSendAttempt: (t) => events.push(`attempt:${t}`),
        onSendNotSent: (t) => events.push(`not-sent:${t}`),
      }).catch(() => undefined);
    };
    await run(json(503, { ok: false, error: 'x', preBroadcast: true }));
    await run(json(503, { ok: false, error: 'x' }));
    await run({ status: 502, text: '<html/>', contentType: 'text/html' });
    expect(events).toEqual(['attempt:relay', 'not-sent:relay', 'attempt:relay', 'attempt:relay']);
  });
});

// The same sink, listed as routes of the records F-CLIENT-202 and F-CLIENT-201.
describe('F-CLIENT-202 route 18 and F-CLIENT-201 route 16: keepSlip and splitAndPay called as the README showed them', () => {
  it.each(['keep', 'split'] as const)('F-CLIENT-202 route 18: %s with no hook and no recoveryMasterKey, the relay answers 502 after it got the permit; the key is on the error', async (op) => {
    const f = makeOp(op);
    const relay = scriptedRelay(() => json(502, { ok: false, error: 'bad gateway' }));
    const { error } = await settle(f.call({ mode: 'human', relayClient: relay.client }));
    expectOutcomeUnknown(expectKeyOnError(error, relay.hits[0]!.newSigner));
  });

  it.each(['keep', 'split'] as const)('F-CLIENT-202 route 18: %s with no hook and no recoveryMasterKey, the paymaster operation is still pending; the key is on the error', async (op) => {
    const f = makeOp(op, { usdcBalance: 50_000_000n });
    const bundler = scriptedBundler('pending');
    try {
      const { error } = await settle(
        f.call({
          paymasterSignerKey: generatePrivateKey(),
          bundlerUrls: ['https://bundler-a.invalid/rpc'],
          bundlerFetch: bundler.bundlerFetch,
        }),
      );
      const e = error as OperationOutcomeUnknownError;
      expect(e.cause).toBeInstanceOf(PaymasterPendingError);
      expectOutcomeUnknown(expectKeyOnError(e, e.newSigner));
    } finally {
      bundler.restore();
    }
  });

  it.each(['keep', 'split'] as const)('F-CLIENT-201 route 16: %s with no hook and no recovery key, the relay request is cut off, then the paymaster tier reverts; the key is on the error', async (op) => {
    const f = makeOp(op, { usdcBalance: 50_000_000n });
    const relay = scriptedRelay(() => ({ network: 'reset' }));
    const bundler = scriptedBundler('reverted');
    try {
      const { error } = await settle(
        f.call({
          mode: 'human',
          relayClient: relay.client,
          paymasterSignerKey: generatePrivateKey(),
          bundlerUrls: ['https://bundler-a.invalid/rpc'],
          bundlerFetch: bundler.bundlerFetch,
        }),
      );
      expect(relay.hits).toHaveLength(1);
      expect(bundler.sent()).toBe(1);
      expectOutcomeUnknown(expectKeyOnError(error, relay.hits[0]!.newSigner));
    } finally {
      bundler.restore();
    }
  });
});

describe('F-CLIENT-215: OperationOutcomeUnknownError never prints a key', () => {
  it.each(OPS)('F-CLIENT-215 error: %s, newPrivateKey is non-enumerable, and JSON.stringify, String and util.inspect of the error show no key', async (op) => {
    const f = makeOp(op);
    const relay = scriptedRelay(() => json(502, { ok: false, error: 'bad gateway' }));
    const { error } = await settle(f.call({ mode: 'human', relayClient: relay.client }));
    const e = expectKeyOnError(error, relay.hits[0]!.newSigner);
    for (const prop of ['newPrivateKey', 'completedBatches', 'cause']) {
      expect(Object.getOwnPropertyDescriptor(e, prop)?.enumerable, `${prop} is enumerable`).toBe(false);
    }
    expect(channelsThatPrint(e, [e.newPrivateKey!, ...f.holderKeys])).toEqual([]);
    expect(JSON.parse(JSON.stringify(e)).newSigner).toBe(e.newSigner);
  });
});
