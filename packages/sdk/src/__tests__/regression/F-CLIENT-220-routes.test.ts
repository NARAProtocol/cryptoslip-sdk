// Route tests for F-CLIENT-220 (run sdk-mcp-2026-11-22, fix group 1, lane A).
//
// The record: combineSlips ran one rearrangeAndPayWithPermits per planned batch and kept every batch's change key
// in a local array returned only after the loop, with no hook. When batch N failed, the change keys of batches
// 1..N-1 were gone. The correction (plan section 3.1 A, item 6): a hook per batch, called with that batch's change
// key before its permits are signed or sent, and an OperationOutcomeUnknownError that carries the change keys and
// results of the batches already done (completedBatches) and the key of the batch that failed.
//
// Every relay, bundler, wallet and chain here is a mock; keys are generated at run time and never printed.

import { decodeFunctionData, type Hex } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { base } from 'viem/chains';
import { describe, expect, it } from 'vitest';
import { CRYPTO_SLIP_VAULT_V32_ABI } from '../../abi.js';
import { ASSETS, deriveSplitChangeSlipKey, MIN_SELF_GAS_BALANCE_WEI, type SdkAssetSymbol, type VaultTag } from '../../index.js';
import {
  combineSlips,
  OperationOutcomeUnknownError,
  type CombineBatchBeforeBroadcast,
  type CombineSlipsOptions,
} from '../../operations.js';
import { PaymasterPendingError, RelayRejectedError, RelayUnavailableError } from '../../paymaster.js';
import {
  CHAIN_TS,
  channelsThatPrint,
  hashOf,
  opsPublicClient,
  reachableKeyAddresses,
  scriptedBundler,
  scriptedRelay,
  type ChainSlip,
  type RelayAnswer,
} from './laneA-mocks.js';

const AMOUNTS: Record<SdkAssetSymbol, bigint> = {
  USDC: 1_000_000n,
  cbBTC: 100_000n,
  NARA: 10n ** 18n,
  ETH: 10n ** 15n,
};
const TWO_GATEWAYS = ['https://relay-a.invalid', 'https://relay-b.invalid'];
const json = (status: number, body: Record<string, unknown>): RelayAnswer => ({ status, body });
const relayOk = (n: number): RelayAnswer => ({ status: 200, body: { ok: true, txHash: hashOf(`combine-ok-${n}`) } });

interface CombineFixture {
  keys: Hex[];
  slipIds: bigint[];
  call: (extra?: Partial<CombineSlipsOptions>) => Promise<{ result?: unknown; error?: unknown }>;
}

/**
 * `unlocked` open slips and `locked` kept No take-back slips, all of one creator.
 * The planner makes batches of at most 10, locked bucket first.
 */
function makeCombine(
  opts: {
    unlocked: number;
    locked?: number;
    vault?: VaultTag;
    asset?: SdkAssetSymbol;
    usdcBalance?: bigint | (() => bigint);
    ethBalance?: bigint | (() => bigint);
    creator?: `0x${string}`;
    /** Spread the locked slips over this many creators (one lock bucket each). */
    lockedCreators?: number;
    signerFor?: (i: number, key: Hex) => unknown;
  },
): CombineFixture {
  const vault = opts.vault ?? 'v33';
  const asset = opts.asset ?? 'USDC';
  const creator = opts.creator ?? privateKeyToAccount(generatePrivateKey()).address;
  const total = opts.unlocked + (opts.locked ?? 0);
  const keys = Array.from({ length: total }, () => generatePrivateKey());
  const slipIds = keys.map((_k, i) => BigInt(100 + i));
  const lockedCreatorList = Array.from({ length: Math.max(1, opts.lockedCreators ?? 1) }, (_x, i) =>
    i === 0 ? creator : privateKeyToAccount(generatePrivateKey()).address,
  );
  const slips = new Map<bigint, ChainSlip>(
    keys.map((k, i) => {
      const isLocked = i >= opts.unlocked;
      return [
        slipIds[i]!,
        {
          amount: AMOUNTS[asset],
          asset: ASSETS[asset].address,
          creator: isLocked ? lockedCreatorList[(i - opts.unlocked) % lockedCreatorList.length]! : creator,
          claimSigner: privateKeyToAccount(k).address,
          ...(isLocked ? { cancelLockedUntil: 9_999_999_999n, nonce: 1n } : {}),
        },
      ];
    }),
  );
  const publicClient = opsPublicClient({
    vault,
    slips,
    ...(opts.usdcBalance !== undefined ? { usdcBalance: opts.usdcBalance } : {}),
    ...(opts.ethBalance !== undefined ? { ethBalance: opts.ethBalance } : {}),
  });
  const call = async (extra: Partial<CombineSlipsOptions> = {}) => {
    try {
      return {
        result: await combineSlips({
          publicClient,
          vault,
          chainTimestampSec: CHAIN_TS,
          slips: slipIds.map((slipId, i) => ({
            slipId,
            claimSigner: (opts.signerFor ? opts.signerFor(i, keys[i]!) : keys[i]!) as Hex,
          })),
          ...extra,
        }),
      };
    } catch (error) {
      return { error };
    }
  };
  return { keys, slipIds, call };
}

/**
 * The error carries every completed batch (hash and change key) and the key of the failed batch.
 * `sentSigners` are the change signers in the order their batches were handed to a transport.
 */
function expectBatchesHandedBack(
  error: unknown,
  expected: { completed: number; batchCount: number; completedHashes?: Hex[]; failedSigner?: string | null },
): OperationOutcomeUnknownError {
  expect(error).toBeInstanceOf(OperationOutcomeUnknownError);
  const e = error as OperationOutcomeUnknownError;
  expect(e.operation).toBe('combine');
  expect(e.batchIndex).toBe(expected.completed);
  expect(e.batchCount).toBe(expected.batchCount);
  expect(e.completedBatches).toHaveLength(expected.completed);
  const reachable = reachableKeyAddresses(e);
  for (const b of e.completedBatches) {
    expect(b.newChangePrivateKey).toBeDefined();
    expect(privateKeyToAccount(b.newChangePrivateKey!).address).toBe(b.newChangeSigner);
    expect(reachable.has(b.newChangeSigner.toLowerCase()), 'a completed batch key is not reachable').toBe(true);
  }
  if (expected.completedHashes) {
    expect(e.completedBatches.map((b) => b.txHash)).toEqual(expected.completedHashes);
  }
  // The failed batch's own key is on the error too.
  expect(e.newPrivateKey).toBeDefined();
  expect(privateKeyToAccount(e.newPrivateKey!).address).toBe(e.newSigner);
  expect(reachable.has(e.newSigner.toLowerCase())).toBe(true);
  if (expected.failedSigner) expect(e.newSigner.toLowerCase()).toBe(expected.failedSigner.toLowerCase());
  return e;
}

function signerInCall(data: Hex): string {
  const d = decodeFunctionData({ abi: CRYPTO_SLIP_VAULT_V32_ABI, data });
  return (d.args as readonly unknown[])[5] as string;
}

describe('F-CLIENT-220: a later batch fails on the relay tier', () => {
  it.each([404, 405, 408, 429, 503])('F-CLIENT-220 route 1: 12 slips, batch 1 accepted, both gateways answer %i for batch 2; the error carries batch 1 hash and change key', async (status) => {
    const f = makeCombine({ unlocked: 12 });
    const relay = scriptedRelay((n) => (n === 0 ? relayOk(0) : json(status, { ok: false, error: 'Too many requests' })), {
      gateways: TWO_GATEWAYS,
    });
    const { error } = await f.call({ mode: 'human', relayClient: relay.client });
    expect(relay.hits).toHaveLength(3);
    const e = expectBatchesHandedBack(error, {
      completed: 1,
      batchCount: 2,
      completedHashes: [hashOf('combine-ok-0')],
      failedSigner: relay.hits[1]!.newSigner,
    });
    expect(e.completedBatches[0]!.newChangeSigner.toLowerCase()).toBe(relay.hits[0]!.newSigner!.toLowerCase());
    expect(e.completedBatches[0]!.consumedSlipIds).toEqual(f.slipIds.slice(0, 10));
    expect(e.cause).toBeInstanceOf(RelayUnavailableError);
  });

  it('F-CLIENT-220 + Task 93 §4.1: batch 2 HTTP 451 is final (no failover) and still carries batch 1 hash and change key', async () => {
    const f = makeCombine({ unlocked: 12 });
    const relay = scriptedRelay((n) => (n === 0 ? relayOk(0) : json(451, { ok: false, error: 'Unavailable for legal reasons' })), {
      gateways: TWO_GATEWAYS,
    });
    const { error } = await f.call({ mode: 'human', relayClient: relay.client });
    expect(relay.hits).toHaveLength(2);
    const e = expectBatchesHandedBack(error, {
      completed: 1,
      batchCount: 2,
      completedHashes: [hashOf('combine-ok-0')],
      failedSigner: relay.hits[1]!.newSigner,
    });
    expect(e.completedBatches[0]!.newChangeSigner.toLowerCase()).toBe(relay.hits[0]!.newSigner!.toLowerCase());
    expect(e.completedBatches[0]!.consumedSlipIds).toEqual(f.slipIds.slice(0, 10));
    expect(e.cause).toBeInstanceOf(RelayRejectedError);
  });

  it.each([400, 403, 409, 422])('F-CLIENT-220 route 2: 12 slips, the relay refuses batch 2 with %i; the error carries batch 1', async (status) => {
    const f = makeCombine({ unlocked: 12 });
    const relay = scriptedRelay((n) =>
      n === 0 ? relayOk(0) : json(status, { ok: false, error: 'Rearrange would fail on-chain: InvalidSlipStatus' }),
    );
    const { error } = await f.call({ mode: 'human', relayClient: relay.client });
    expect(relay.hits).toHaveLength(2);
    const e = expectBatchesHandedBack(error, { completed: 1, batchCount: 2, completedHashes: [hashOf('combine-ok-0')] });
    expect(e.cause).toBeInstanceOf(RelayRejectedError);
  });

  it.each([
    ['route 3: the sender of an unkept slip of batch 2 takes it back after batch 1 landed', 'Rearrange would fail on-chain: InvalidSlipStatus'],
    ['route 10: a short ttlSeconds leaves batch 2 under the relay deadline margin', 'Deadline too close'],
    ['route 17: a second process spends a slip of batch 2 between batches', 'Rearrange would fail on-chain: InvalidSlipStatus'],
  ])('F-CLIENT-220 %s; the relay refuses batch 2 before sending (preBroadcast) and the error carries batch 1', async (_l, message) => {
    const f = makeCombine({ unlocked: 12 });
    const relay = scriptedRelay((n) => (n === 0 ? relayOk(0) : json(400, { ok: false, error: message, preBroadcast: true })));
    const { error } = await f.call({ mode: 'human', relayClient: relay.client, ttlSeconds: 120 });
    const e = expectBatchesHandedBack(error, { completed: 1, batchCount: 2, completedHashes: [hashOf('combine-ok-0')] });
    // Earlier batch 1 moved money on chain, so top-level definitePreBroadcast is false;
    // failedBatchDefinitePreBroadcast reports that batch 2 itself was pre-broadcast.
    expect(e.definitePreBroadcast).toBe(false);
    expect(e.failedBatchDefinitePreBroadcast).toBe(true);
    expect(e.deadline).toBeTypeOf('bigint');
  });

  it.each<[string, RelayAnswer]>([
    ['HTTP 500 JSON', json(500, { ok: false, error: 'Relay unavailable' })],
    ['an HTML 502 page', { status: 502, text: '<html>502</html>', contentType: 'text/html' }],
    ['the client abort', { network: 'abort' }],
  ])('F-CLIENT-220 route 4: the relay broadcasts batch 2 and then answers %s; the error carries batch 2 key and batch 1', async (_l, answer) => {
    const f = makeCombine({ unlocked: 12 });
    const relay = scriptedRelay((n) => (n === 0 ? relayOk(0) : answer));
    const { error } = await f.call({ mode: 'human', relayClient: relay.client });
    const e = expectBatchesHandedBack(error, {
      completed: 1,
      batchCount: 2,
      failedSigner: relay.hits[1]!.newSigner,
    });
    expect(e.definitePreBroadcast).toBe(false);
  });

  it('F-CLIENT-220 route 26: a hostile relay accepts batch 1, sends batch 2 itself and answers 500; both change keys stay with the caller', async () => {
    const f = makeCombine({ unlocked: 21 });
    const relay = scriptedRelay((n) => (n < 2 ? relayOk(n) : json(500, { ok: false, error: 'internal' })));
    const { error } = await f.call({ partnerKey: 'partner-test-key', relayClient: relay.client });
    expectBatchesHandedBack(error, {
      completed: 2,
      batchCount: 3,
      completedHashes: [hashOf('combine-ok-0'), hashOf('combine-ok-1')],
      failedSigner: relay.hits[2]!.newSigner,
    });
  });
});

describe('F-CLIENT-220: a later batch fails on the paymaster or direct tier', () => {
  it('F-CLIENT-220 route 5: agent mode with paymasterSignerKey, batch 2 UserOperation is still pending after the poll window; the error carries batch 1', async () => {
    const f = makeCombine({ unlocked: 12, usdcBalance: 50_000_000n });
    const bundler = scriptedBundler((n) => (n === 0 ? 'ok' : 'pending'));
    try {
      const { error } = await f.call({
        mode: 'agent',
        paymasterSignerKey: generatePrivateKey(),
        bundlerUrls: ['https://bundler-a.invalid/rpc'],
        bundlerFetch: bundler.bundlerFetch,
      });
      expect(bundler.sent()).toBe(2);
      const e = expectBatchesHandedBack(error, { completed: 1, batchCount: 2, completedHashes: [bundler.txHashOf(0)] });
      expect(e.cause).toBeInstanceOf(PaymasterPendingError);
      expect(e.definitePreBroadcast).toBe(false);
    } finally {
      bundler.restore();
    }
  });

  it('F-CLIENT-220 route 5: the bundler answer of batch 2 is lost after it took the operation; the error carries batch 1 and batch 2 key', async () => {
    const f = makeCombine({ unlocked: 12, usdcBalance: 50_000_000n });
    const bundler = scriptedBundler((n) => (n === 0 ? 'ok' : 'answer-lost'));
    try {
      const { error } = await f.call({
        mode: 'agent',
        paymasterSignerKey: generatePrivateKey(),
        bundlerUrls: ['https://bundler-a.invalid/rpc'],
        bundlerFetch: bundler.bundlerFetch,
      });
      const e = expectBatchesHandedBack(error, { completed: 1, batchCount: 2 });
      expect(e.definitePreBroadcast).toBe(false);
    } finally {
      bundler.restore();
    }
  });

  it('F-CLIENT-220 route 6: batch 1 pays its gas in USDC and leaves under $0.10 for batch 2, so no tier is left; the error carries batch 1', async () => {
    let bundlerSent = 0;
    const f = makeCombine({ unlocked: 12, usdcBalance: () => (bundlerSent >= 1 ? 50_000n : 50_000_000n) });
    const bundler = scriptedBundler('ok');
    try {
      const { error } = await f.call({
        mode: 'agent',
        paymasterSignerKey: generatePrivateKey(),
        bundlerUrls: ['https://bundler-a.invalid/rpc'],
        bundlerFetch: async (url, init) => {
          const res = await bundler.bundlerFetch(url, init);
          bundlerSent = bundler.sent();
          return res;
        },
      });
      expect(bundler.sent()).toBe(1);
      const e = expectBatchesHandedBack(error, { completed: 1, batchCount: 2, completedHashes: [bundler.txHashOf(0)] });
      // Batch 1 moved money on chain; batch 2 was never handed to any tier.
      expect(e.definitePreBroadcast).toBe(false);
      expect(e.failedBatchDefinitePreBroadcast).toBe(true);
    } finally {
      bundler.restore();
    }
  });

  it('F-CLIENT-220 route 7: walletClient.sendTransaction throws on batch 2 after the node took it; the error carries batch 1 and batch 2 key', async () => {
    const f = makeCombine({ unlocked: 12, ethBalance: 10n ** 18n });
    const sent: Hex[] = [];
    const walletClient = {
      account: privateKeyToAccount(generatePrivateKey()),
      chain: base,
      sendTransaction: async (tx: { data: Hex }) => {
        sent.push(tx.data);
        if (sent.length === 2) throw new Error('nonce too low (mock, after the node took it)');
        return hashOf(`wallet-${sent.length}`);
      },
    };
    const { error } = await f.call({ walletClient: walletClient as unknown as CombineSlipsOptions['walletClient'] });
    expect(sent).toHaveLength(2);
    const e = expectBatchesHandedBack(error, {
      completed: 1,
      batchCount: 2,
      completedHashes: [hashOf('wallet-1')],
      failedSigner: signerInCall(sent[1]!),
    });
    expect(e.completedBatches[0]!.newChangeSigner.toLowerCase()).toBe(signerInCall(sent[0]!).toLowerCase());
  });

  it('F-CLIENT-220 route 7: a directBroadcast callback throws on batch 2; the error carries batch 1 and batch 2 key', async () => {
    const f = makeCombine({ unlocked: 12 });
    const sent: Hex[] = [];
    const { error } = await f.call({
      directBroadcast: async (call) => {
        sent.push(call.data);
        if (sent.length === 2) throw new Error('user rejected in the wallet');
        return hashOf(`direct-${sent.length}`);
      },
    });
    expectBatchesHandedBack(error, {
      completed: 1,
      batchCount: 2,
      completedHashes: [hashOf('direct-1')],
      failedSigner: signerInCall(sent[1]!),
    });
  });

  it('F-CLIENT-220 route 7: the wallet ETH drops under the self-gas floor after batch 1; the error carries batch 1', async () => {
    let sentCount = 0;
    const f = makeCombine({ unlocked: 12, ethBalance: () => (sentCount >= 1 ? MIN_SELF_GAS_BALANCE_WEI - 1n : 10n ** 18n) });
    const walletClient = {
      account: privateKeyToAccount(generatePrivateKey()),
      chain: base,
      sendTransaction: async () => {
        sentCount += 1;
        return hashOf(`wallet-${sentCount}`);
      },
    };
    const { error } = await f.call({ walletClient: walletClient as unknown as CombineSlipsOptions['walletClient'] });
    expect(sentCount).toBe(1);
    const e = expectBatchesHandedBack(error, { completed: 1, batchCount: 2, completedHashes: [hashOf('wallet-1')] });
    expect(e.definitePreBroadcast).toBe(false);
    expect(e.failedBatchDefinitePreBroadcast).toBe(true);
  });

  it('F-CLIENT-220 route 27: the caller onStatus throws when the direct tier starts batch 2; the error carries batch 1', async () => {
    const f = makeCombine({ unlocked: 12, ethBalance: 10n ** 18n });
    let directStarts = 0;
    let sentCount = 0;
    const walletClient = {
      account: privateKeyToAccount(generatePrivateKey()),
      chain: base,
      sendTransaction: async () => {
        sentCount += 1;
        return hashOf(`wallet-${sentCount}`);
      },
    };
    const { error } = await f.call({
      walletClient: walletClient as unknown as CombineSlipsOptions['walletClient'],
      onStatus: (msg) => {
        if (/directly on Base/.test(msg) && ++directStarts === 2) throw new Error('status sink closed');
      },
    });
    expect(sentCount).toBe(1);
    expectBatchesHandedBack(error, { completed: 1, batchCount: 2, completedHashes: [hashOf('wallet-1')] });
  });
});

describe('F-CLIENT-220: signers, crashes and boundaries', () => {
  it('F-CLIENT-220 route 8: the claim signer of slip 11 (first of batch 2) refuses to sign; the error carries batch 1', async () => {
    const f = makeCombine({
      unlocked: 12,
      signerFor: (i, key) => {
        if (i !== 10) return key;
        const acct = privateKeyToAccount(key);
        return {
          ...acct,
          signTypedData: async () => {
            throw new Error('User rejected the request.');
          },
        };
      },
    });
    const relay = scriptedRelay((n) => relayOk(n));
    const { error } = await f.call({ mode: 'human', relayClient: relay.client });
    expect(relay.hits).toHaveLength(1);
    const e = expectBatchesHandedBack(error, { completed: 1, batchCount: 2, completedHashes: [hashOf('combine-ok-0')] });
    expect(e.definitePreBroadcast).toBe(false);
    expect(e.failedBatchDefinitePreBroadcast).toBe(true);
  });

  it('F-CLIENT-220 route 14: the hook of every batch runs before that batch is sent, so a crash during any later wait loses no key', async () => {
    const f = makeCombine({ unlocked: 21 });
    const order: string[] = [];
    const hooked: CombineBatchBeforeBroadcast[] = [];
    const relay = scriptedRelay((n, body) => {
      order.push(`send:${String(body.newChangeSigner)}`);
      return relayOk(n);
    });
    const { result } = await f.call({
      mode: 'human',
      relayClient: relay.client,
      onBeforeBroadcast: (b) => {
        hooked.push(b);
        order.push(`hook:${b.newChangeSigner}`);
      },
    });
    expect(result).toBeDefined();
    expect(hooked.map((b) => [b.batchIndex, b.batchCount])).toEqual([
      [0, 3],
      [1, 3],
      [2, 3],
    ]);
    expect(order).toEqual(hooked.flatMap((b) => [`hook:${b.newChangeSigner}`, `send:${b.newChangeSigner}`]));
    for (const b of hooked) {
      expect(privateKeyToAccount(b.newChangePrivateKey!).address).toBe(b.newChangeSigner);
      expect(b.changeKeySource).toBe('random');
    }
  });

  it('F-CLIENT-220 route 14: when the hook of batch 2 throws, batch 2 is not sent and the error carries batch 1', async () => {
    const f = makeCombine({ unlocked: 12 });
    const relay = scriptedRelay((n) => relayOk(n));
    const { error } = await f.call({
      mode: 'human',
      relayClient: relay.client,
      onBeforeBroadcast: (b) => {
        if (b.batchIndex === 1) throw new Error('disk full');
      },
    });
    expect(relay.hits).toHaveLength(1);
    const e = expectBatchesHandedBack(error, { completed: 1, batchCount: 2, completedHashes: [hashOf('combine-ok-0')] });
    expect(e.definitePreBroadcast).toBe(false);
    expect(e.failedBatchDefinitePreBroadcast).toBe(true);
  });

  it('F-CLIENT-220 route 14: when the hook of batch 1 throws, nothing is sent and the error reaches the caller unchanged', async () => {
    const f = makeCombine({ unlocked: 12 });
    const relay = scriptedRelay((n) => relayOk(n));
    const storeFailed = new Error('disk full');
    const { error } = await f.call({
      mode: 'human',
      relayClient: relay.client,
      onBeforeBroadcast: () => {
        throw storeFailed;
      },
    });
    expect(relay.hits).toHaveLength(0);
    expect(error).toBe(storeFailed);
  });

  it.each([
    ['11 unlocked slips (9 + 2)', { unlocked: 11 }, 2],
    ['12 unlocked slips (10 + 2)', { unlocked: 12 }, 2],
    ['21 unlocked slips (10 + 9 + 2)', { unlocked: 21 }, 3],
    ['2 kept No take-back slips and 2 unlocked slips (locked bucket first)', { unlocked: 2, locked: 2 }, 2],
  ] as const)('F-CLIENT-220 route 19: %s, the last batch fails; the error carries every earlier batch', async (_l, shape, batches) => {
    const f = makeCombine(shape);
    const relay = scriptedRelay((n) => (n < batches - 1 ? relayOk(n) : json(429, { ok: false, error: 'Too many requests' })));
    const { error } = await f.call({ mode: 'human', relayClient: relay.client });
    expectBatchesHandedBack(error, {
      completed: batches - 1,
      batchCount: batches,
      completedHashes: Array.from({ length: batches - 1 }, (_x, i) => hashOf(`combine-ok-${i}`)),
    });
  });

  it('F-CLIENT-220 route 20: a combine of one batch whose relay fails after it got the permit; the error carries the change key', async () => {
    const f = makeCombine({ unlocked: 3 });
    const relay = scriptedRelay(() => json(502, { ok: false, error: 'bad gateway' }));
    const { error } = await f.call({ mode: 'human', relayClient: relay.client });
    expectBatchesHandedBack(error, { completed: 0, batchCount: 1, failedSigner: relay.hits[0]!.newSigner });
  });

  it('F-CLIENT-220 route 23: recoveryMasterKey whose derived key collides for batch 1; the random fallback is reported by the hook and kept on the error when batch 2 fails', async () => {
    const master = generatePrivateKey();
    const derived1 = privateKeyToAccount(deriveSplitChangeSlipKey(master, 'v33', 100n)).address;
    const f = makeCombine({ unlocked: 12, creator: derived1 });
    const sources: Array<string | null> = [];
    const relay = scriptedRelay((n) => (n === 0 ? relayOk(0) : json(429, { ok: false, error: 'Too many requests' })));
    const { error } = await f.call({
      mode: 'human',
      relayClient: relay.client,
      recoveryMasterKey: master,
      onBeforeBroadcast: (b) => {
        sources.push(b.changeKeySource);
      },
    });
    expect(sources).toEqual(['random_after_collision', 'derived']);
    const e = expectBatchesHandedBack(error, { completed: 1, batchCount: 2 });
    expect(e.completedBatches[0]!.changeKeySource).toBe('random_after_collision');
    expect(e.newPrivateKey).toBe(deriveSplitChangeSlipKey(master, 'v33', 110n));
  });
});

describe('F-CLIENT-220: vaults, assets and settings', () => {
  const matrix = (['v33', 'v32'] as const).flatMap((vault) =>
    (Object.keys(AMOUNTS) as SdkAssetSymbol[]).map((asset) => [vault, asset] as const),
  );
  it.each(matrix)('F-CLIENT-220 routes 24 and 25: vault %s, asset %s, 12 slips, batch 2 answers 429; the error carries batch 1', async (vault, asset) => {
    const f = makeCombine({ unlocked: 12, vault, asset });
    const relay = scriptedRelay((n) => (n === 0 ? relayOk(0) : json(429, { ok: false, error: 'Too many requests' })));
    const { error } = await f.call({ mode: 'human', relayClient: relay.client });
    const e = expectBatchesHandedBack(error, { completed: 1, batchCount: 2, completedHashes: [hashOf('combine-ok-0')] });
    expect(e.vault).toBe(vault);
  });

  it.each<[string, Partial<CombineSlipsOptions>]>([
    ['mode partner', { mode: 'partner' }],
    ['a partnerKey', { partnerKey: 'partner-test-key' }],
    ['telegramInitData', { telegramInitData: 'query_id=1&user=%7B%22id%22%3A1%7D&hash=abc' }],
    ['allowHumanRelayInAgentMode', { mode: 'agent', allowHumanRelayInAgentMode: true }],
  ])('F-CLIENT-220 route 35: %s, batch 2 answers 429; the error carries batch 1', async (_l, extra) => {
    const f = makeCombine({ unlocked: 12 });
    const relay = scriptedRelay((n) => (n === 0 ? relayOk(0) : json(429, { ok: false, error: 'Too many requests' })));
    const { error } = await f.call({ relayClient: relay.client, ...extra });
    expectBatchesHandedBack(error, { completed: 1, batchCount: 2, completedHashes: [hashOf('combine-ok-0')] });
  });
});

// The same sink, listed as routes of the records F-CLIENT-202 and F-CLIENT-201.
describe('F-CLIENT-202 route 17 and F-CLIENT-201 route 15: multi-batch combineSlips', () => {
  it('F-CLIENT-202 route 17: 12 slips, no hook, no recovery key, batch 2 fails on the relay after it got the permit; the error carries batch 1 and batch 2 keys', async () => {
    const f = makeCombine({ unlocked: 12 });
    const relay = scriptedRelay((n) => (n === 0 ? relayOk(0) : json(502, { ok: false, error: 'bad gateway' })));
    const { error } = await f.call({ mode: 'human', relayClient: relay.client });
    const e = expectBatchesHandedBack(error, {
      completed: 1,
      batchCount: 2,
      completedHashes: [hashOf('combine-ok-0')],
      failedSigner: relay.hits[1]!.newSigner,
    });
    expect(e.definitePreBroadcast).toBe(false);
  });

  it('F-CLIENT-201 route 15: 4 kept No take-back slips of two creators (two lock buckets), bucket 2 transport throws after bucket 1 landed; the error carries bucket 1', async () => {
    const f = makeCombine({ unlocked: 0, locked: 4, lockedCreators: 2 });
    const relay = scriptedRelay((n) => (n === 0 ? relayOk(0) : { network: 'abort' }));
    const hooked: CombineBatchBeforeBroadcast[] = [];
    const { error } = await f.call({
      mode: 'human',
      relayClient: relay.client,
      onBeforeBroadcast: (b) => {
        hooked.push(b);
      },
    });
    expect(hooked.map((b) => b.bucketKey.startsWith('locked'))).toEqual([true, true]);
    expectBatchesHandedBack(error, {
      completed: 1,
      batchCount: 2,
      completedHashes: [hashOf('combine-ok-0')],
      failedSigner: relay.hits[1]!.newSigner,
    });
  });
});

describe('F-CLIENT-220: the combine error never prints a key', () => {
  it('F-CLIENT-220 error: completedBatches and newPrivateKey are non-enumerable, and JSON.stringify, String and util.inspect show no change key', async () => {
    const f = makeCombine({ unlocked: 21 });
    const relay = scriptedRelay((n) => (n < 2 ? relayOk(n) : json(502, { ok: false, error: 'bad gateway' })));
    const { error } = await f.call({ mode: 'human', relayClient: relay.client });
    const e = expectBatchesHandedBack(error, { completed: 2, batchCount: 3 });
    expect(Object.getOwnPropertyDescriptor(e, 'completedBatches')?.enumerable).toBe(false);
    expect(Object.getOwnPropertyDescriptor(e, 'newPrivateKey')?.enumerable).toBe(false);
    const secrets = [e.newPrivateKey!, ...e.completedBatches.map((b) => b.newChangePrivateKey!), ...f.keys];
    expect(channelsThatPrint(e, secrets)).toEqual([]);
    const parsed = JSON.parse(JSON.stringify(e)) as { completedBatches: Array<{ txHash: string }> };
    expect(parsed.completedBatches.map((b) => b.txHash)).toEqual([hashOf('combine-ok-0'), hashOf('combine-ok-1')]);
  });
});
