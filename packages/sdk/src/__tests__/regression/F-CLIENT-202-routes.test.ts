// Route tests for F-CLIENT-202 (run sdk-mcp-2026-11-22, fix group 1, lane A).
//
// The record: executeBatchPayoutSlips kept the prepared slips (the only copy of their claim keys) in a local
// variable and dropped them on any throw after a transaction was sent. The correction (plan section 3.1 A,
// items 1 to 4): checks that need no send run first and fail as a plain BatchValidationError; an
// onBeforeBroadcast hook gets every prepared slip before the first send; any failure after the first send
// attempt is a BatchPayoutIncompleteError that carries the prepared slips, the hashes, the receipts and the
// matched slips.
//
// Every test counts the sends of its mock (wallet sendTransaction and bundler eth_sendUserOperation). No key is
// printed in any failure message.

import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { describe, expect, it } from 'vitest';
import {
  BatchPayoutIncompleteError,
  BatchValidationError,
  CreatorBindingViolationError,
  executeBatchPayoutSlips,
  type ExecuteBatchPayoutOptions,
  type PayoutSlipItemInput,
  type PreparedBatchPayout,
} from '../../batch.js';
import { CANONICAL_SIMPLE_7702_DELEGATION_CODE, PaymasterPendingError } from '../../paymaster.js';
import * as sdkRoot from '../../index.js';
import { CHAIN_TS, channelsThatPrint, makeBatchHarness, reachableKeyAddresses, reachableStrings } from './laneA-mocks.js';

type Harness = ReturnType<typeof makeBatchHarness>;

async function runBatch(
  h: Harness,
  signerKey: `0x${string}`,
  items: readonly PayoutSlipItemInput[],
  extra: Partial<ExecuteBatchPayoutOptions> = {},
): Promise<{ result?: Awaited<ReturnType<typeof executeBatchPayoutSlips>>; error?: unknown; hookCalls: PreparedBatchPayout[] }> {
  const hookCalls: PreparedBatchPayout[] = [];
  try {
    const result = await executeBatchPayoutSlips({
      signer: signerKey,
      items,
      chainTimestampSec: CHAIN_TS,
      publicClient: h.publicClient,
      ...(h.walletClient ? { walletClient: h.walletClient as unknown as ExecuteBatchPayoutOptions['walletClient'] } : {}),
      bundlerUrls: ['https://bundler-a.invalid/rpc'],
      bundlerFetch: h.bundlerFetch,
      onBeforeBroadcast: (p) => {
        hookCalls.push(p);
        h.onBeforeBroadcast(p);
      },
      ...extra,
    });
    return { result, hookCalls };
  } catch (error) {
    return { error, hookCalls };
  }
}

/** Every prepared slip's secret (claim key, or claim code) is reachable from what the caller got back. */
function expectEverySecretReachable(handedBack: unknown, prepared: PreparedBatchPayout): void {
  const keyed = reachableKeyAddresses(handedBack);
  const strings = reachableStrings(handedBack);
  for (const s of prepared.slips) {
    if (s.claimPrivateKey) {
      expect(keyed.has(s.claimSigner.toLowerCase()), `claim key of slip ${s.index} not handed back`).toBe(true);
    } else {
      expect(strings.includes(s.claimCode!), `claim code of slip ${s.index} not handed back`).toBe(true);
    }
  }
}

function expectIncomplete(err: unknown): BatchPayoutIncompleteError {
  expect(err).toBeInstanceOf(BatchPayoutIncompleteError);
  expect(err).toBeInstanceOf(BatchValidationError);
  return err as BatchPayoutIncompleteError;
}

function expectRefusedBeforeSend(r: { error?: unknown; hookCalls: unknown[] }, h: Harness, pattern: RegExp): void {
  expect(r.error).toBeInstanceOf(BatchValidationError);
  expect(r.error).not.toBeInstanceOf(BatchPayoutIncompleteError);
  expect((r.error as Error).message).toMatch(pattern);
  expect(h.sends(), 'a send happened although the problem was known before the first send').toBe(0);
  expect(r.hookCalls).toHaveLength(0);
}

const USDC_1 = { amount: 1_000_000n, asset: 'USDC' as const };
const ETH_SMALL = { amount: 5_000_000_000_000n, asset: 'ETH' as const };

describe('F-CLIENT-202: checks before the first send are plain BatchValidationErrors and send nothing', () => {
  it('F-CLIENT-202 route 1: ERC-20 and ETH items with no walletClient (the stdio default) are refused before the USDC Multicall is sent', async () => {
    const key = generatePrivateKey();
    const h = makeBatchHarness(key, { withWalletClient: false });
    try {
      const r = await runBatch(h, key, [{ ...USDC_1, noTakeBack: true }, ETH_SMALL]);
      expectRefusedBeforeSend(r, h, /walletClient is required to send native ETH/);
    } finally {
      h.restore();
    }
  });

  it('F-CLIENT-202 pre-send: an ERC-20 Multicall with neither a walletClient nor a raw key for the paymaster is refused before any send', async () => {
    const key = generatePrivateKey();
    const h = makeBatchHarness(key, { withWalletClient: false });
    try {
      const r = await runBatch(h, key, [USDC_1, USDC_1], {
        signer: privateKeyToAccount(key) as unknown as ExecuteBatchPayoutOptions['signer'],
      });
      expectRefusedBeforeSend(r, h, /walletClient \(or paymasterSignerKey/);
    } finally {
      h.restore();
    }
  });

  it('F-CLIENT-202 pre-send: a walletClient account that is not the creator of the native ETH slips is refused before the ERC-20 Multicall is sent', async () => {
    const key = generatePrivateKey();
    const h = makeBatchHarness(key, { walletAccountKey: generatePrivateKey() });
    try {
      const r = await runBatch(h, key, [USDC_1, ETH_SMALL]);
      expectRefusedBeforeSend(r, h, /is not the creator the slips were prepared for/);
    } finally {
      h.restore();
    }
  });

  it('F-CLIENT-202 pre-send: a shareOrigin that cannot make a slip link is refused before any send', async () => {
    const key = generatePrivateKey();
    const h = makeBatchHarness(key);
    try {
      const r = await runBatch(h, key, [USDC_1, ETH_SMALL], { shareOrigin: 'http://insecure.example' });
      expectRefusedBeforeSend(r, h, /cannot be turned into a slip link/);
      const r2 = await runBatch(h, key, [USDC_1], { shareOrigin: 'https://t.me' });
      expectRefusedBeforeSend(r2, h, /cannot be turned into a slip link/);
    } finally {
      h.restore();
    }
  });

  it('F-CLIENT-202 hook: onBeforeBroadcast runs exactly once, after the checks and before the first send, with every prepared slip', async () => {
    const key = generatePrivateKey();
    const h = makeBatchHarness(key);
    try {
      const r = await runBatch(h, key, [USDC_1, { ...USDC_1, mode: 'code' }, ETH_SMALL]);
      expect(r.error).toBeUndefined();
      expect(r.hookCalls).toHaveLength(1);
      expect(r.hookCalls[0]!.slips).toHaveLength(3);
      expect(h.events[0]!.kind).toBe('hook');
      expect(h.events.filter((e) => e.kind === 'hook')).toHaveLength(1);
      expect(h.sends()).toBe(2);
      // The hook got the very slips the result describes.
      expect(r.result!.prepared).toBe(r.hookCalls[0]);
      expect(r.result!.mintedSlips).toHaveLength(3);
      expectEverySecretReachable(r.hookCalls, r.result!.prepared);
    } finally {
      h.restore();
    }
  });

  it('F-CLIENT-202 hook: when onBeforeBroadcast throws, nothing is sent and its error reaches the caller unchanged', async () => {
    const key = generatePrivateKey();
    const h = makeBatchHarness(key);
    try {
      const storeFailed = new Error('could not store the payout keys');
      const r = await runBatch(h, key, [USDC_1, ETH_SMALL], {
        onBeforeBroadcast: () => {
          throw storeFailed;
        },
      });
      expect(r.error).toBe(storeFailed);
      expect(h.sends()).toBe(0);
    } finally {
      h.restore();
    }
  });
});

describe('F-CLIENT-202: every failure after the first send attempt carries the slips', () => {
  it('F-CLIENT-202 route 2: chunk 2 of a paymaster batch finds no USDC left for gas after chunk 1 minted; the error carries both slips, chunk 1 hash, receipt and minted slip', async () => {
    const key = generatePrivateKey();
    const h = makeBatchHarness(key, {
      withWalletClient: false,
      usdcBalance: (sent) => (sent === 0 ? 50_000_000n : 0n),
    });
    try {
      const r = await runBatch(h, key, [USDC_1, USDC_1], { maxSlipsPerTx: 1, useCirclePaymaster: true });
      const e = expectIncomplete(r.error);
      expect(h.sends()).toBe(1);
      expect(e.failedTransactionIndex).toBe(1);
      expect(e.txHashes).toEqual([h.txHashes[0]]);
      expect(e.receipts).toHaveLength(1);
      expect(e.mintedSlips.map((m) => m.index)).toEqual([0]);
      expect(e.prepared).toBe(r.hookCalls[0]);
      expect(e.cause).toBeInstanceOf(BatchValidationError);
      expectEverySecretReachable(e, e.prepared);
    } finally {
      h.restore();
    }
  });

  it('F-CLIENT-202 route 2: with a walletClient, chunk 2 of a 2-chunk ERC-20 batch reverts after chunk 1 confirmed; the error carries both slips', async () => {
    const key = generatePrivateKey();
    const h = makeBatchHarness(key, { receipt: (n) => (n === 1 ? 'reverted' : 'ok') });
    try {
      const r = await runBatch(h, key, [USDC_1, USDC_1, USDC_1], { maxSlipsPerTx: 2 });
      const e = expectIncomplete(r.error);
      expect(e.failedTransactionIndex).toBe(1);
      expect(e.txHashes).toEqual(h.txHashes);
      expect(e.receipts).toHaveLength(1);
      expect(e.mintedSlips.map((m) => m.index)).toEqual([0, 1]);
      expectEverySecretReachable(e, e.prepared);
    } finally {
      h.restore();
    }
  });

  it('F-CLIENT-202 route 3: a one-slip payout whose paymaster operation is still pending after the poll window throws an error that carries the slip', async () => {
    const key = generatePrivateKey();
    const h = makeBatchHarness(key, { withWalletClient: false, userOp: () => 'pending' });
    try {
      const r = await runBatch(h, key, [{ ...USDC_1, noTakeBack: true }]);
      const e = expectIncomplete(r.error);
      expect(e.cause).toBeInstanceOf(PaymasterPendingError);
      expect(e.failedTransactionIndex).toBe(0);
      expect(e.txHashes).toEqual([]);
      expect(h.sends()).toBe(1);
      expectEverySecretReachable(e, e.prepared);
    } finally {
      h.restore();
    }
  });

  it('F-CLIENT-202 route 3: a one-slip paymaster payout whose receipt wait rejects after the operation was mined throws an error that carries the slip and the hash', async () => {
    const key = generatePrivateKey();
    const h = makeBatchHarness(key, { withWalletClient: false, receipt: () => 'reject' });
    try {
      const r = await runBatch(h, key, [{ ...USDC_1, mode: 'code' }]);
      const e = expectIncomplete(r.error);
      expect(e.txHashes).toEqual(h.txHashes);
      expect(e.receipts).toHaveLength(0);
      expectEverySecretReachable(e, e.prepared);
    } finally {
      h.restore();
    }
  });

  // sdkHashes: the hashes the SDK was given (a send that throws returns none, even when the node took the
  // transaction); chainHashes: the transactions the mock node holds.
  it.each([
    ['a later transaction reverts', { receipt: (n: number) => (n === 1 ? 'reverted' : 'ok') }, 2, 2],
    ['the receipt wait of a later transaction rejects', { receipt: (n: number) => (n === 1 ? 'reject' : 'ok') }, 2, 2],
    ['sendTransaction throws after the node accepted the transaction', { send: (n: number) => (n === 1 ? 'throw-after-accept' : 'ok') }, 1, 2],
    ['sendTransaction throws before the node accepted it (outcome unknown to the SDK)', { send: (n: number) => (n === 1 ? 'throw-before-accept' : 'ok') }, 1, 1],
  ] as const)('F-CLIENT-202 route 4: with a walletClient, %s; the error carries every slip and the hashes sent so far', async (_label, script, sdkHashes, chainHashes) => {
    const key = generatePrivateKey();
    const h = makeBatchHarness(key, script as Parameters<typeof makeBatchHarness>[1]);
    try {
      const r = await runBatch(h, key, [{ ...USDC_1, noTakeBack: true }, ETH_SMALL]);
      const e = expectIncomplete(r.error);
      expect(e.failedTransactionIndex).toBe(1);
      expect(h.txHashes).toHaveLength(chainHashes);
      expect(e.txHashes).toEqual(h.txHashes.slice(0, sdkHashes));
      expect(h.sends()).toBe(2);
      // The node may hold a transaction whose hash the SDK never got: only the keys reach that slip.
      expectEverySecretReachable(e, e.prepared);
    } finally {
      h.restore();
    }
  });

  it('F-CLIENT-202 route 5: direct_eoa ETH mode sends one transaction per slip; when send 2 of 3 fails, the error carries all three slips', async () => {
    const key = generatePrivateKey();
    const h = makeBatchHarness(key, { send: (n) => (n === 1 ? 'throw-after-accept' : 'ok') });
    try {
      const r = await runBatch(h, key, [ETH_SMALL, ETH_SMALL, ETH_SMALL], { ethExecutionMode: 'direct_eoa' });
      const e = expectIncomplete(r.error);
      expect(e.prepared.transactions).toHaveLength(3);
      expect(e.failedTransactionIndex).toBe(1);
      expect(e.receipts).toHaveLength(1);
      expect(e.mintedSlips.map((m) => m.index)).toEqual([0]);
      expect(h.sends()).toBe(2);
      expectEverySecretReachable(e, e.prepared);
    } finally {
      h.restore();
    }
  });

  it('F-CLIENT-202 route 5: direct_eoa chosen automatically for a plain EOA with several ETH items; a failed receipt wait on slip 2 keeps every key', async () => {
    const key = generatePrivateKey();
    const h = makeBatchHarness(key, { receipt: (n) => (n === 1 ? 'reject' : 'ok') });
    try {
      const r = await runBatch(h, key, [ETH_SMALL, ETH_SMALL]);
      const e = expectIncomplete(r.error);
      expect(e.prepared.transactions.map((t) => t.strategy)).toEqual(['direct_eoa_eth', 'direct_eoa_eth']);
      expectEverySecretReachable(e, e.prepared);
    } finally {
      h.restore();
    }
  });

  it('F-CLIENT-202 route 6: Simple7702 ETH self-batch in several chunks; the receipt wait of chunk 2 rejects and the error carries all four slips', async () => {
    const key = generatePrivateKey();
    const h = makeBatchHarness(key, {
      creatorCode: CANONICAL_SIMPLE_7702_DELEGATION_CODE as `0x${string}`,
      receipt: (n) => (n === 1 ? 'reject' : 'ok'),
    });
    try {
      const r = await runBatch(h, key, [ETH_SMALL, ETH_SMALL, ETH_SMALL, ETH_SMALL], {
        ethExecutionMode: 'eip7702_self_batch',
        maxSlipsPerTx: 2,
      });
      const e = expectIncomplete(r.error);
      expect(e.prepared.transactions.map((t) => t.strategy)).toEqual([
        'simple7702_eth_self_batch',
        'simple7702_eth_self_batch',
      ]);
      expect(e.mintedSlips.map((m) => m.index)).toEqual([0, 1]);
      expectEverySecretReachable(e, e.prepared);
    } finally {
      h.restore();
    }
  });

  it('F-CLIENT-202 route 7: the bundler takes the operation but its answer is lost; the error carries the slips', async () => {
    const key = generatePrivateKey();
    const h = makeBatchHarness(key, { withWalletClient: false, userOp: () => 'answer-lost' });
    try {
      const r = await runBatch(h, key, [{ ...USDC_1, noTakeBack: true }, USDC_1]);
      const e = expectIncomplete(r.error);
      expect(h.sends()).toBe(1);
      expect(e.failedTransactionIndex).toBe(0);
      expectEverySecretReachable(e, e.prepared);
    } finally {
      h.restore();
    }
  });

  it('F-CLIENT-202 route 8: every transaction confirmed, then the receipt parser throws (creator mismatch); the error carries the slips, all hashes and all receipts', async () => {
    const key = generatePrivateKey();
    const h = makeBatchHarness(key, { receipt: (n) => (n === 1 ? 'wrong-creator' : 'ok') });
    try {
      const r = await runBatch(h, key, [USDC_1, USDC_1, USDC_1], { maxSlipsPerTx: 1 });
      const e = expectIncomplete(r.error);
      expect(e.failedTransactionIndex).toBeNull();
      expect(e.cause).toBeInstanceOf(CreatorBindingViolationError);
      expect(e.txHashes).toEqual(h.txHashes);
      expect(e.receipts).toHaveLength(3);
      // The receipts that do parse are still matched; the bad one is left out, its slip is in prepared.
      expect(e.mintedSlips.map((m) => m.index)).toEqual([0, 2]);
      expectEverySecretReachable(e, e.prepared);
    } finally {
      h.restore();
    }
  });

  it('F-CLIENT-202 route 10: a short ttlSeconds lets chunk 2 authorisations expire after chunk 1 confirmed; the revert of chunk 2 carries both slips', async () => {
    const key = generatePrivateKey();
    const h = makeBatchHarness(key, { receipt: (n) => (n === 1 ? 'reverted' : 'ok') });
    try {
      const r = await runBatch(h, key, [USDC_1, USDC_1], { maxSlipsPerTx: 1, ttlSeconds: 120 });
      const e = expectIncomplete(r.error);
      expect(e.prepared.slips.every((s) => s.validBefore === BigInt(CHAIN_TS + 120))).toBe(true);
      expect(e.failedTransactionIndex).toBe(1);
      expectEverySecretReachable(e, e.prepared);
    } finally {
      h.restore();
    }
  });

  const assetAmounts = {
    USDC: 1_000_000n,
    cbBTC: 100_000n,
    NARA: 10n ** 18n,
    ETH: 10n ** 15n,
  } as const;
  const matrix = (['v33', 'v32'] as const).flatMap((vault) =>
    (Object.keys(assetAmounts) as (keyof typeof assetAmounts)[]).map((asset) => [vault, asset] as const),
  );
  it.each(matrix)('F-CLIENT-202 route 11: vault %s, asset %s; the receipt wait of transaction 2 rejects and the error carries both slips', async (vault, asset) => {
    const key = generatePrivateKey();
    const h = makeBatchHarness(key, { receipt: (n) => (n === 1 ? 'reject' : 'ok') });
    try {
      const item = { amount: assetAmounts[asset], asset };
      const r = await runBatch(h, key, [item, item], {
        vault,
        maxSlipsPerTx: 1,
        ...(asset === 'ETH' ? { ethExecutionMode: 'direct_eoa' as const } : {}),
      });
      const e = expectIncomplete(r.error);
      expect(e.prepared.vault).toBe(vault);
      expect(e.prepared.slips.every((s) => s.asset === asset)).toBe(true);
      expect(e.failedTransactionIndex).toBe(1);
      expect(e.mintedSlips.map((m) => m.index)).toEqual([0]);
      expectEverySecretReachable(e, e.prepared);
    } finally {
      h.restore();
    }
  });
});

describe('F-CLIENT-202: BatchPayoutIncompleteError never prints a key', () => {
  it('F-CLIENT-202 error: prepared and mintedSlips are non-enumerable, and JSON.stringify, String and util.inspect of the error show no claim key, code or salt', async () => {
    const key = generatePrivateKey();
    const h = makeBatchHarness(key, { receipt: (n) => (n === 1 ? 'reject' : 'ok') });
    try {
      const r = await runBatch(h, key, [USDC_1, { ...USDC_1, mode: 'code' }, ETH_SMALL]);
      const e = expectIncomplete(r.error);
      for (const prop of ['prepared', 'mintedSlips', 'receipts', 'cause']) {
        expect(Object.getOwnPropertyDescriptor(e, prop)?.enumerable, `${prop} is enumerable`).toBe(false);
      }
      expect(Object.keys(e)).not.toContain('prepared');
      const secrets = e.prepared.slips.flatMap((s) => [s.claimPrivateKey ?? '', s.claimCode ?? '', s.codeSalt ?? '']);
      expect(secrets.filter(Boolean).length).toBeGreaterThanOrEqual(4);
      // The matched slips carry their links (with the key in the fragment): those must not print either.
      const links = e.mintedSlips.map((m) => m.url);
      expect(links.length).toBeGreaterThan(0);
      expect(channelsThatPrint(e, [...secrets, ...links])).toEqual([]);
      expect(e.message).toMatch(/error\.prepared/);
    } finally {
      h.restore();
    }
  });

  it('F-CLIENT-202 error: the new names are exported from the package root', () => {
    expect(sdkRoot.BatchPayoutIncompleteError).toBe(BatchPayoutIncompleteError);
    expect(sdkRoot.OperationOutcomeUnknownError).toBeTypeOf('function');
  });
});
