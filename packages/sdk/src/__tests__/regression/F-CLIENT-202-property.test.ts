// Property test for F-CLIENT-202 (run sdk-mcp-2026-11-22, fix group 1, lane P).
//
// The record: executeBatchPayoutSlips kept the prepared slips (the only copy of their claim keys) in a local
// variable and dropped them on any throw after a transaction was sent. The route tests (F-CLIENT-202-routes)
// replay one sequence each. This file tests the security property itself, over generated cases:
//
//   For a random batch (which assets, how many items, how many chunks, which transport) and a random failure
//   (which transaction, and which kind), the caller ends up holding the secret of EVERY prepared slip: it is
//   in the returned result, or on the thrown BatchPayoutIncompleteError (error.prepared). The hook
//   onBeforeBroadcast saw every secret before the first send. When the hook throws, nothing was sent. When
//   nothing was sent at all, nothing is on the mock chain. The error never prints a secret.
//
// "On the mock chain" means: the mock node or bundler took the transaction (its hash exists), whether or not
// the SDK ever learned that hash. The claim signers are read from the bytes that went on the wire, not from
// the SDK's own bookkeeping.
//
// The generator is mulberry32 with a fixed seed: the same cases on every run. Keys are made at run time by
// the SDK and by generatePrivateKey; no case depends on their value. A failure prints the seed, the case
// number and the case (without keys); SDK_PROPERTY_CASE=<number> replays that one case.

import { decodeFunctionData, type Address, type Hex } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { describe, expect, it } from 'vitest';
import { CRYPTO_SLIP_VAULT_V32_ABI, MULTICALL3_ABI, SIMPLE_7702_ACCOUNT_ABI } from '../../abi.js';
import {
  BatchPayoutIncompleteError,
  BatchValidationError,
  executeBatchPayoutSlips,
  type BatchPayoutExecutionResult,
  type ExecuteBatchPayoutOptions,
  type PayoutSlipItemInput,
  type PreparedBatchPayout,
} from '../../batch.js';
import type { VaultTag } from '../../constants.js';
import { CANONICAL_SIMPLE_7702_DELEGATION_CODE } from '../../paymaster.js';
import {
  CHAIN_TS,
  channelsThatPrint,
  makeBatchHarness,
  must,
  reachableKeyAddresses,
  reachableStrings,
  runProperty,
  skipPaymasterPollWait,
  tally,
  type BatchHarnessOptions,
  type Rng,
} from './laneA-mocks.js';

const SEED = 0x2021_1123;
const CASES = 200;

const TRANSPORTS = ['wallet-client', 'paymaster', 'direct-eth', 'eip7702-self-batch'] as const;
type Transport = (typeof TRANSPORTS)[number];

const KINDS = [
  'none',
  'hook-throws',
  'send-throws-after-accept',
  'send-throws-before-accept',
  'revert',
  'receipt-never-comes',
  'userop-still-pending',
  'bundler-answer-lost',
  'no-usdc-left-for-gas',
  'parse-error-after-all-confirmed',
] as const;
type Kind = (typeof KINDS)[number];

// The failure kinds each transport can meet. A wallet send can throw; a bundler can hold the operation or
// lose its answer; the paymaster check can find no USDC left for gas.
const WALLET_KINDS: readonly Kind[] = [
  'none',
  'hook-throws',
  'send-throws-after-accept',
  'send-throws-before-accept',
  'revert',
  'receipt-never-comes',
  'parse-error-after-all-confirmed',
];
const KINDS_BY_TRANSPORT: Record<Transport, readonly Kind[]> = {
  'wallet-client': WALLET_KINDS,
  paymaster: [
    'none',
    'hook-throws',
    'revert',
    'receipt-never-comes',
    'userop-still-pending',
    'bundler-answer-lost',
    'no-usdc-left-for-gas',
    'parse-error-after-all-confirmed',
  ],
  'direct-eth': WALLET_KINDS,
  'eip7702-self-batch': WALLET_KINDS,
};

type Erc20 = 'USDC' | 'cbBTC' | 'NARA';
type ItemAsset = Erc20 | 'ETH';
const UNIT: Record<ItemAsset, bigint> = { USDC: 1_000_000n, cbBTC: 100_000n, NARA: 10n ** 18n, ETH: 10n ** 15n };

interface ItemSpec {
  asset: ItemAsset;
  multiple: number;
  mode: 'open' | 'code';
  noTakeBack: boolean;
}

interface Case {
  transport: Transport;
  kind: Kind;
  vault: VaultTag;
  items: ItemSpec[];
  maxSlipsPerTx: number;
  /** Which transaction fails: floor(failAt * number of transactions). */
  failAt: number;
  /** paymaster only: also give a wallet client, so a failed USDC check falls back to it. */
  walletFallback: boolean;
  useCirclePaymaster: boolean;
  /** paymaster only: the operation reverts (bundler says so) or its transaction receipt says reverted. */
  revertVia: 'userop' | 'receipt';
  /** direct-eth only: leave ethExecutionMode unset so the SDK picks direct_eoa for a plain EOA. */
  autoEthMode: boolean;
}

function genItem(rng: Rng, asset: ItemAsset): ItemSpec {
  return { asset, multiple: rng.int(1, 3), mode: 'open', noTakeBack: rng.chance(0.3) };
}

function generate(rng: Rng): Case {
  const transport = rng.pick(TRANSPORTS);
  const kind = rng.pick(KINDS_BY_TRANSPORT[transport]);
  const erc20 = (): ItemAsset => rng.pick<Erc20>(['USDC', 'cbBTC', 'NARA']);
  let items: ItemSpec[];
  switch (transport) {
    case 'wallet-client': {
      const nErc = rng.int(0, 3);
      const nEth = rng.int(nErc === 0 ? 1 : 0, 2);
      items = [
        ...Array.from({ length: nErc }, () => genItem(rng, erc20())),
        ...Array.from({ length: nEth }, () => genItem(rng, 'ETH')),
      ];
      break;
    }
    case 'paymaster':
      items = Array.from({ length: rng.int(1, 4) }, () => genItem(rng, erc20()));
      break;
    case 'direct-eth':
      items = Array.from({ length: rng.int(1, 4) }, () => genItem(rng, 'ETH'));
      break;
    case 'eip7702-self-batch':
      items = Array.from({ length: rng.int(2, 4) }, () => genItem(rng, 'ETH'));
      break;
  }
  // Code mode runs scrypt (about half a second per slip): one code slip in a few cases keeps the run short.
  if (rng.chance(0.05)) items[rng.int(0, items.length - 1)]!.mode = 'code';
  const walletFallback = transport === 'paymaster' && rng.chance(0.25);
  return {
    transport,
    kind,
    vault: rng.pick<VaultTag>(['v33', 'v32']),
    items,
    maxSlipsPerTx: rng.int(1, 3),
    failAt: rng.next(),
    walletFallback,
    // With a wallet client the SDK takes the paymaster only when asked to (useCirclePaymaster).
    useCirclePaymaster: walletFallback || rng.chance(0.5),
    revertVia: rng.pick(['userop', 'receipt'] as const),
    autoEthMode: rng.chance(0.4),
  };
}

function describeCase(c: Case): string {
  const items = c.items
    .map((i) => `${i.asset}x${i.multiple}${i.mode === 'code' ? ':code' : ''}${i.noTakeBack ? ':lock' : ''}`)
    .join(',');
  return (
    `transport=${c.transport} kind=${c.kind} vault=${c.vault} items=[${items}] maxSlipsPerTx=${c.maxSlipsPerTx} ` +
    `failAt=${c.failAt.toFixed(3)} walletFallback=${c.walletFallback} useCirclePaymaster=${c.useCirclePaymaster} ` +
    `revertVia=${c.revertVia} autoEthMode=${c.autoEthMode}`
  );
}

// Every claim signer in calldata that went on the wire: a vault mint, a Multicall3 of mints, or a Simple7702
// execute / executeBatch wrapping either.
function claimSignersOnWire(data: Hex, depth = 0): Address[] {
  if (depth > 4) return [];
  try {
    const d = decodeFunctionData({ abi: CRYPTO_SLIP_VAULT_V32_ABI, data });
    if (d.functionName === 'mintSlipETHWithEscrow') return [(d.args as readonly unknown[])[0] as Address];
    if (d.functionName === 'mintSlipERC20WithAuthorization' || d.functionName === 'mintSlipERC20WithPermit') {
      return [((d.args as readonly unknown[])[0] as { claimSigner: Address }).claimSigner];
    }
  } catch {
    /* not a vault call */
  }
  try {
    const d = decodeFunctionData({ abi: MULTICALL3_ABI, data });
    if (d.functionName === 'aggregate3') {
      const calls = (d.args as readonly unknown[])[0] as readonly { callData: Hex }[];
      return calls.flatMap((c) => claimSignersOnWire(c.callData, depth + 1));
    }
  } catch {
    /* not a Multicall3 call */
  }
  try {
    const d = decodeFunctionData({ abi: SIMPLE_7702_ACCOUNT_ABI, data });
    if (d.functionName === 'execute') return claimSignersOnWire((d.args as readonly unknown[])[2] as Hex, depth + 1);
    if (d.functionName === 'executeBatch') {
      const calls = (d.args as readonly unknown[])[0] as readonly { data: Hex }[];
      return calls.flatMap((c) => claimSignersOnWire(c.data, depth + 1));
    }
  } catch {
    /* not a Simple7702 call */
  }
  return [];
}

// So the baseline (where the class does not exist) reports a property failure instead of a TypeError.
function isInstance(value: unknown, cls: unknown): boolean {
  return typeof cls === 'function' && value instanceof (cls as new (...a: never[]) => unknown);
}

/** The secrets of one prepared slip, as the caller would need them to claim it. */
function secretsOf(s: PreparedBatchPayout['slips'][number]): string[] {
  return [s.claimPrivateKey ?? '', s.claimCode ?? '', s.codeSalt ?? ''].filter(Boolean);
}

/** Every slip's secret is reachable from `handedBack` (keys as 64-hex runs; claim codes and salts as strings). */
function slipsWithoutSecret(handedBack: unknown, prepared: PreparedBatchPayout): number[] {
  const keyed = reachableKeyAddresses(handedBack);
  const strings = new Set(reachableStrings(handedBack));
  const missing: number[] = [];
  for (const s of prepared.slips) {
    const ok =
      s.mode === 'code'
        ? Boolean(s.claimCode && s.codeSalt && strings.has(s.claimCode) && strings.has(s.codeSalt))
        : keyed.has(s.claimSigner.toLowerCase());
    if (!ok) missing.push(s.index);
  }
  return missing;
}

type Outcome = 'result' | 'incomplete-error' | 'refused-before-any-send' | 'hook-error';

/**
 * How many transactions the SDK makes: ERC-20 slips in Multicall3 chunks of maxSlipsPerTx, then the ETH slips,
 * one transaction each (direct) or in chunks (7702 self-batch). Worked out here, not read from the hook, so the
 * failure lands on the same transaction even where no hook is ever called (the baseline).
 */
function expectedTransactionCount(c: Case): number {
  const nEth = c.items.filter((i) => i.asset === 'ETH').length;
  const nErc = c.items.length - nEth;
  const ethTx = c.transport === 'eip7702-self-batch' ? Math.ceil(nEth / c.maxSlipsPerTx) : nEth;
  return Math.ceil(nErc / c.maxSlipsPerTx) + ethTx;
}

async function runCase(c: Case, outcomes: Outcome[]): Promise<void> {
  const signerKey = generatePrivateKey();
  const nTx = expectedTransactionCount(c);
  const target = c.kind === 'none' || c.kind === 'hook-throws' ? -1 : Math.min(nTx - 1, Math.floor(c.failAt * nTx));
  const at = (n: number) => n === target;
  const scripts: BatchHarnessOptions = {
    send: (n) =>
      at(n) && c.kind === 'send-throws-after-accept'
        ? 'throw-after-accept'
        : at(n) && c.kind === 'send-throws-before-accept'
          ? 'throw-before-accept'
          : 'ok',
    receipt: (n) => {
      if (!at(n)) return 'ok';
      if (c.kind === 'receipt-never-comes') return 'reject';
      if (c.kind === 'revert' && (c.transport !== 'paymaster' || c.revertVia === 'receipt')) return 'reverted';
      if (c.kind === 'parse-error-after-all-confirmed') return 'wrong-creator';
      return 'ok';
    },
    userOp: (n) => {
      if (!at(n)) return 'ok';
      if (c.kind === 'userop-still-pending') return 'pending';
      if (c.kind === 'bundler-answer-lost') return 'answer-lost';
      if (c.kind === 'revert' && c.revertVia === 'userop') return 'reverted';
      return 'ok';
    },
    usdcBalance: (sent) => (c.kind === 'no-usdc-left-for-gas' && target >= 0 && sent >= target ? 0n : 50_000_000n),
    withWalletClient: c.transport !== 'paymaster' || c.walletFallback,
    ...(c.transport === 'eip7702-self-batch'
      ? { creatorCode: CANONICAL_SIMPLE_7702_DELEGATION_CODE as Hex }
      : {}),
  };
  const h = makeBatchHarness(signerKey, scripts);
  const restoreTimers = skipPaymasterPollWait();

  // What went on the wire and was taken by the mock node or bundler: the mock chain.
  const onChainSigners: string[] = [];
  if (h.walletClient) {
    const send = h.walletClient.sendTransaction;
    h.walletClient.sendTransaction = async (tx) => {
      const before = h.txHashes.length;
      try {
        return await send(tx);
      } finally {
        if (h.txHashes.length > before) onChainSigners.push(...claimSignersOnWire(tx.data).map((a) => a.toLowerCase()));
      }
    };
  }
  const bundlerFetch = h.bundlerFetch;
  const wrappedBundlerFetch: typeof bundlerFetch = async (url, init) => {
    const body = JSON.parse(String(init.body)) as { method: string; params: unknown[] };
    const before = h.txHashes.length;
    try {
      return await bundlerFetch(url, init);
    } finally {
      if (body.method === 'eth_sendUserOperation' && h.txHashes.length > before) {
        const op = body.params[0] as { callData: Hex };
        onChainSigners.push(...claimSignersOnWire(op.callData).map((a) => a.toLowerCase()));
      }
    }
  };

  const hookSeen: PreparedBatchPayout[] = [];
  const hookError = new Error('could not store the payout keys (mock)');
  const items: PayoutSlipItemInput[] = c.items.map((i) => ({
    asset: i.asset,
    amount: UNIT[i.asset] * BigInt(i.multiple),
    mode: i.mode,
    noTakeBack: i.noTakeBack,
  }));

  let result: BatchPayoutExecutionResult | undefined;
  let error: unknown;
  try {
    result = await executeBatchPayoutSlips({
      signer: signerKey,
      items,
      vault: c.vault,
      chainTimestampSec: CHAIN_TS,
      maxSlipsPerTx: c.maxSlipsPerTx,
      publicClient: h.publicClient,
      ...(h.walletClient ? { walletClient: h.walletClient as unknown as ExecuteBatchPayoutOptions['walletClient'] } : {}),
      ...(c.transport === 'paymaster' ? { useCirclePaymaster: c.useCirclePaymaster } : {}),
      ...(c.transport === 'direct-eth' && !(c.autoEthMode && items.length > 1) ? { ethExecutionMode: 'direct_eoa' as const } : {}),
      ...(c.transport === 'eip7702-self-batch' ? { ethExecutionMode: 'eip7702_self_batch' as const } : {}),
      bundlerUrls: ['https://bundler-a.invalid/rpc'],
      bundlerFetch: wrappedBundlerFetch,
      onBeforeBroadcast: (p) => {
        hookSeen.push(p);
        h.onBeforeBroadcast(p);
        if (c.kind === 'hook-throws') throw hookError;
      },
    });
  } catch (err) {
    error = err;
  } finally {
    restoreTimers();
    h.restore();
  }

  const sends = h.sends();
  const firstSend = h.events.findIndex((e) => e.kind === 'send' || e.kind === 'userop');
  const hookAt = h.events.findIndex((e) => e.kind === 'hook');

  // 1. The main property, read from the mock chain: every slip the mock node or bundler took has its secret in
  // what the caller got back. A code-mode slip is looked up in the prepared slips the caller can see.
  const handedBack = result ?? error;
  const visiblePrepared =
    hookSeen[0] ?? result?.prepared ?? (error as { prepared?: PreparedBatchPayout } | undefined)?.prepared;
  const keyed = reachableKeyAddresses(handedBack);
  const strings = new Set(reachableStrings(handedBack));
  for (const a of onChainSigners) {
    const slip = visiblePrepared?.slips.find((s) => s.claimSigner.toLowerCase() === a);
    const held =
      slip?.mode === 'code'
        ? Boolean(slip.claimCode && slip.codeSalt && strings.has(slip.claimCode) && strings.has(slip.codeSalt))
        : keyed.has(a);
    must(
      held,
      `a slip on the mock chain (claim signer ${a}) has no secret in the ${result ? 'result' : 'thrown error'} (${onChainSigners.length} slip(s) on the mock chain, ${sends} send(s), ${error ? (error as Error).name : 'no error'})`,
    );
  }

  // 2. The hook saw every prepared slip, with its secret, once, before the first send.
  must(hookSeen.length === 1, `onBeforeBroadcast ran ${hookSeen.length} times (expected once)`);
  const prepared = hookSeen[0]!;
  must(prepared.slips.length === items.length, `the hook saw ${prepared.slips.length} of ${items.length} slips`);
  must(prepared.transactions.length === nTx, `the SDK made ${prepared.transactions.length} transactions, the test expected ${nTx}`);
  must(firstSend === -1 || (hookAt >= 0 && hookAt < firstSend), 'a transaction was sent before onBeforeBroadcast ran');
  for (const s of prepared.slips) {
    if (s.mode === 'code') {
      must(Boolean(s.claimCode && s.codeSalt), `the hook got no claim code or salt for slip ${s.index}`);
    } else {
      must(
        Boolean(s.claimPrivateKey) && privateKeyToAccount(s.claimPrivateKey!).address === s.claimSigner,
        `the hook got no matching claim key for slip ${s.index}`,
      );
    }
  }
  const preparedSigners = new Set(prepared.slips.map((s) => s.claimSigner.toLowerCase()));
  for (const a of onChainSigners) must(preparedSigners.has(a), `a slip on the mock chain (${a}) is not one the hook saw`);

  // 3. When the hook throws, nothing was sent and its error reaches the caller.
  if (c.kind === 'hook-throws') {
    must(error === hookError, 'the hook error did not reach the caller unchanged');
    must(sends === 0, `${sends} send(s) after the hook threw`);
    outcomes.push('hook-error');
    return;
  }

  // 4. Nothing sent: nothing on the mock chain. Something sent: the secret of EVERY prepared slip goes back to
  // the caller, also of slips whose transaction was never sent (the caller cannot tell which were).
  if (error !== undefined && sends === 0) {
    must(onChainSigners.length === 0 && h.txHashes.length === 0, 'refused before any send, yet the mock chain holds a transaction');
    outcomes.push('refused-before-any-send');
    return;
  }
  const missing = slipsWithoutSecret(handedBack, prepared);
  must(
    missing.length === 0,
    `${missing.length} of ${prepared.slips.length} slip secret(s) are not in the ${result ? 'result' : 'thrown error'} (slip indexes ${missing.join(',')}; ${onChainSigners.length} slip(s) on the mock chain, ${sends} send(s))`,
  );

  if (result) {
    must(c.kind === 'none' || (c.kind === 'no-usdc-left-for-gas' && c.walletFallback), `kind ${c.kind} returned a result`);
    must(result.mintedSlips.length === items.length, `${result.mintedSlips.length} of ${items.length} slips matched in the result`);
    outcomes.push('result');
    return;
  }

  // 5. A failure after a send is a BatchPayoutIncompleteError with the transactions done so far.
  must(
    isInstance(error, BatchPayoutIncompleteError) && isInstance(error, BatchValidationError),
    `a failure after ${sends} send(s) is ${(error as Error)?.name ?? typeof error}, not BatchPayoutIncompleteError`,
  );
  const e = error as BatchPayoutIncompleteError;
  must(e.prepared === prepared, 'error.prepared is not the object the hook saw');
  const parseError = c.kind === 'parse-error-after-all-confirmed';
  must(
    e.failedTransactionIndex === (parseError ? null : target),
    `failedTransactionIndex is ${String(e.failedTransactionIndex)}, expected ${parseError ? 'null' : target}`,
  );
  const confirmed = parseError ? nTx : target;
  must(e.receipts.length === confirmed, `error.receipts has ${e.receipts.length}, expected ${confirmed}`);
  for (const hash of h.txHashes.slice(0, confirmed)) {
    must(e.txHashes.includes(hash), 'the hash of a confirmed transaction is not on the error');
  }
  for (const hash of e.txHashes) must(h.txHashes.includes(hash), 'error.txHashes holds a hash the mock chain never had');
  const matched = new Set(e.mintedSlips.map((m) => m.index));
  for (let t = 0; t < confirmed; t++) {
    if (parseError && t === target) continue;
    for (const idx of prepared.transactions[t]!.slipIndices) {
      must(matched.has(idx), `slip ${idx} of confirmed transaction ${t} is not in error.mintedSlips`);
    }
  }

  // 6. Printing the error shows no secret and no link.
  const printed = channelsThatPrint(e, [...prepared.slips.flatMap(secretsOf), ...e.mintedSlips.map((m) => m.url)]);
  must(printed.length === 0, `printing the error shows a secret through: ${printed.join(', ')}`);
  outcomes.push('incomplete-error');
}

describe('F-CLIENT-202 property: every prepared slip key reaches the caller, whatever fails', () => {
  it('F-CLIENT-202 property: for 200 generated batches and failures, every prepared slip secret is in the result or on BatchPayoutIncompleteError, the hook saw every secret before the first send, and a throwing hook sends nothing', async () => {
    const outcomes: Outcome[] = [];
    const report = await runProperty({
      name: 'F-CLIENT-202 property',
      seed: SEED,
      cases: CASES,
      generate,
      describe: describeCase,
      run: (c) => runCase(c, outcomes),
    });

    const kinds = tally(report.cases.map((c) => c.kind), KINDS);
    const transports = tally(report.cases.map((c) => c.transport), TRANSPORTS);
    const pairsExpected = TRANSPORTS.flatMap((t) => KINDS_BY_TRANSPORT[t].map((k) => `${t} / ${k}`));
    const pairs = tally(report.cases.map((c) => `${c.transport} / ${c.kind}`), pairsExpected);
    const outcomeTally = tally(outcomes, ['result', 'incomplete-error', 'refused-before-any-send', 'hook-error']);
    console.log(
      `F-CLIENT-202 property: ${report.ran} case(s), seed 0x${SEED.toString(16)}\n` +
        `failure kinds:\n${kinds.table}\ntransports:\n${transports.table}\noutcomes:\n${outcomeTally.table}`,
    );

    expect(report.failures, report.failures.slice(0, 5).join('\n\n')).toEqual([]);
    // A replay (SDK_PROPERTY_CASE) runs one case and then fails here on purpose: the suite never passes on less.
    expect(report.ran, 'SDK_PROPERTY_CASE is set: only the replayed case ran').toBe(CASES);
    expect(report.ran).toBeGreaterThanOrEqual(200);
    expect(kinds.missing, 'failure kinds never generated').toEqual([]);
    expect(transports.missing, 'transports never generated').toEqual([]);
    expect(pairs.missing, 'transport and failure pairs never generated').toEqual([]);
    // The failures were real: each class of outcome occurred.
    expect(outcomeTally.missing, 'outcome classes never reached').toEqual([]);
    // The run takes 15 to 25 s on its own and up to 30 s inside the whole suite; the limit leaves room for a
    // loaded machine, so the suite gives the same result on every run.
  }, 60_000);
});
