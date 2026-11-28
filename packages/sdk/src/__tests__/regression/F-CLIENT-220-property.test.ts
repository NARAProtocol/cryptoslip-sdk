// Property test for F-CLIENT-220 (run sdk-mcp-2026-11-22, fix group 1, lane P).
//
// The record: combineSlips ran one rearrangeAndPayWithPermits per planned batch and kept every batch's change key
// in a local array returned only after the loop. When batch N failed, the change keys of batches 1..N-1 were
// gone, and nobody could ever claim or take back those change slips. The route tests (F-CLIENT-220-routes)
// replay one sequence each. This file tests the security property itself, over generated cases:
//
//   For a random plan of combine batches (how many slips, how many creator groups, payment amount zero or
//   not, with or without recoveryMasterKey, with or without the hook) on a random transport, and a random
//   failing batch with a random failure kind:
//   - no key that controls a slip on the mock chain exists only inside the call: the change key of every
//     batch that landed is in the result or on the thrown error;
//   - the error carries the change key and the result (tx hash) of EVERY batch already done, and the key of
//     the batch that failed;
//   - the hook saw each batch's change key before that batch went on the wire, and a throwing hook stops its
//     batch from being sent;
//   - the error never prints a key, and never says "nothing was sent" for a batch that landed.
//
// "Landed" is what the mocks did, not what the SDK reports: the relay answered 200 (or broadcast and then
// failed), the bundler took the operation, the wallet's node took the transaction. The change signer is read
// from the bytes that went on the wire.
//
// The generator is mulberry32 with a fixed seed: the same cases on every run. Keys are made at run time; no
// case depends on their value. A failure prints the seed, the case number and the case (without keys);
// SDK_PROPERTY_CASE=<number> replays that one case.

import { decodeFunctionData, getAddress, type Address, type Hex } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { base } from 'viem/chains';
import { describe, expect, it } from 'vitest';
import { CRYPTO_SLIP_VAULT_V32_ABI, SIMPLE_7702_ACCOUNT_ABI } from '../../abi.js';
import { ASSETS, minSlipAmount, type SdkAssetSymbol, type VaultTag } from '../../constants.js';
import {
  combineSlips,
  OperationOutcomeUnknownError,
  planCombineSlipBuckets,
  type CombineBatchBeforeBroadcast,
  type CombineSlipsOptions,
  type CombineSlipsResult,
} from '../../operations.js';
import { MIN_SELF_GAS_BALANCE_WEI } from '../../paymaster.js';
import { computeRearrangeSlipIdsHash } from '../../permits.js';
import {
  CHAIN_TS,
  channelsThatPrint,
  hashOf,
  must,
  opsPublicClient,
  reachableKeyAddresses,
  runProperty,
  scriptedBundler,
  scriptedRelay,
  skipPaymasterPollWait,
  tally,
  type ChainSlip,
  type RelayAnswer,
  type Rng,
  type UserOpScript,
} from './laneA-mocks.js';

const SEED = 0x2201_1123;
const CASES = 200;
const ZERO = '0x0000000000000000000000000000000000000000';

const TRANSPORTS = ['relay', 'paymaster', 'wallet-client', 'direct-broadcast'] as const;
type Transport = (typeof TRANSPORTS)[number];

const KINDS = [
  'none',
  'hook-throws',
  'signer-refuses',
  'relay-unavailable',
  'relay-rejected',
  'relay-rejected-said-not-sent',
  'relay-fails-after-send',
  'userop-still-pending',
  'bundler-answer-lost',
  'userop-reverted',
  'no-usdc-left-for-gas',
  'send-throws-after-accept',
  'eth-under-self-gas-floor',
  'status-callback-throws',
] as const;
type Kind = (typeof KINDS)[number];

const KINDS_BY_TRANSPORT: Record<Transport, readonly Kind[]> = {
  relay: [
    'none',
    'hook-throws',
    'signer-refuses',
    'relay-unavailable',
    'relay-rejected',
    'relay-rejected-said-not-sent',
    'relay-fails-after-send',
  ],
  paymaster: [
    'none',
    'hook-throws',
    'signer-refuses',
    'userop-still-pending',
    'bundler-answer-lost',
    'userop-reverted',
    'no-usdc-left-for-gas',
  ],
  'wallet-client': [
    'none',
    'hook-throws',
    'signer-refuses',
    'send-throws-after-accept',
    'eth-under-self-gas-floor',
    'status-callback-throws',
  ],
  'direct-broadcast': ['none', 'hook-throws', 'signer-refuses', 'send-throws-after-accept'],
};

// Kinds whose failing batch never goes on the wire.
const NEVER_ON_WIRE: ReadonlySet<Kind> = new Set<Kind>([
  'hook-throws',
  'signer-refuses',
  'no-usdc-left-for-gas',
  'eth-under-self-gas-floor',
  'status-callback-throws',
]);

const UNAVAILABLE_STATUSES = [404, 405, 408, 429, 451, 503] as const;
const REJECTED_STATUSES = [400, 403, 409, 422] as const;
const AFTER_SEND_ANSWERS = ['json-500', 'html-502', 'abort', 'reset'] as const;
const UNIT: Record<SdkAssetSymbol, bigint> = { USDC: 1_000_000n, cbBTC: 100_000n, NARA: 10n ** 18n, ETH: 10n ** 15n };

interface Case {
  transport: Transport;
  kind: Kind;
  vault: VaultTag;
  asset: SdkAssetSymbol;
  unlocked: number;
  locked: number;
  /** The locked slips are spread over this many creators (one lock bucket each). */
  lockedCreators: number;
  /** Each slip's amount, in units of UNIT[asset]. */
  multiples: number[];
  payment: 'zero' | 'part' | 'all';
  /** 'part' only: the payment in units of UNIT[asset]. */
  paymentUnits: number;
  withHook: boolean;
  withRecovery: boolean;
  /** Which batch fails: floor(failAt * number of batches). */
  failAt: number;
  relayStatus: number;
  afterSend: (typeof AFTER_SEND_ANSWERS)[number];
  gateways: 1 | 2;
  relayAuth: 'human' | 'partner';
}

function generate(rng: Rng): Case {
  const transport = rng.pick(TRANSPORTS);
  const withHook = rng.chance(0.7);
  const kinds = KINDS_BY_TRANSPORT[transport].filter((k) => withHook || k !== 'hook-throws');
  const kind = rng.pick(kinds);
  const paid = rng.chance(0.25);
  let unlocked: number;
  let locked = 0;
  let lockedCreators = 1;
  if (paid) {
    // A payment allows one batch of at most 10 slips, all of one bucket.
    unlocked = rng.int(1, 10);
  } else {
    unlocked = rng.int(0, 21);
    locked = rng.int(0, 5);
    lockedCreators = rng.int(1, 3);
    if (unlocked + locked < 2) unlocked += 2;
  }
  const multiples = Array.from({ length: unlocked + locked }, () => rng.int(1, 3));
  const totalUnits = multiples.reduce((a, b) => a + b, 0);
  const payment: Case['payment'] = !paid ? 'zero' : totalUnits >= 2 && rng.chance(0.6) ? 'part' : 'all';
  return {
    transport,
    kind,
    vault: rng.pick<VaultTag>(['v33', 'v32']),
    asset: rng.pick<SdkAssetSymbol>(['USDC', 'cbBTC', 'NARA', 'ETH']),
    unlocked,
    locked,
    lockedCreators,
    multiples,
    payment,
    paymentUnits: payment === 'part' ? rng.int(1, totalUnits - 1) : 0,
    withHook,
    withRecovery: rng.chance(0.4),
    failAt: rng.next(),
    relayStatus:
      kind === 'relay-unavailable' ? rng.pick(UNAVAILABLE_STATUSES) : kind === 'relay-rejected' ? rng.pick(REJECTED_STATUSES) : 400,
    afterSend: rng.pick(AFTER_SEND_ANSWERS),
    gateways: rng.pick([1, 2] as const),
    relayAuth: rng.pick(['human', 'partner'] as const),
  };
}

function describeCase(c: Case): string {
  return (
    `transport=${c.transport} kind=${c.kind} vault=${c.vault} asset=${c.asset} unlocked=${c.unlocked} locked=${c.locked} ` +
    `lockedCreators=${c.lockedCreators} multiples=[${c.multiples.join(',')}] payment=${c.payment}` +
    `${c.payment === 'part' ? `:${c.paymentUnits}` : ''} hook=${c.withHook} recoveryMasterKey=${c.withRecovery} ` +
    `failAt=${c.failAt.toFixed(3)} relayStatus=${c.relayStatus} afterSend=${c.afterSend} gateways=${c.gateways} relayAuth=${c.relayAuth}`
  );
}

/** The rearrange call in calldata that went on the wire (direct, or inside a Simple7702 execute). */
function rearrangeOnWire(data: Hex, depth = 0): { slipIds: bigint[]; newChangeSigner: Address } | null {
  if (depth > 3) return null;
  try {
    const d = decodeFunctionData({ abi: CRYPTO_SLIP_VAULT_V32_ABI, data });
    if (d.functionName === 'rearrangeAndPayWithPermits') {
      const args = d.args as readonly unknown[];
      return { slipIds: [...(args[0] as readonly bigint[])], newChangeSigner: args[5] as Address };
    }
  } catch {
    /* not a vault call */
  }
  try {
    const d = decodeFunctionData({ abi: SIMPLE_7702_ACCOUNT_ABI, data });
    if (d.functionName === 'execute') return rearrangeOnWire((d.args as readonly unknown[])[2] as Hex, depth + 1);
    if (d.functionName === 'executeBatch') {
      for (const call of (d.args as readonly unknown[])[0] as readonly { data: Hex }[]) {
        const found = rearrangeOnWire(call.data, depth + 1);
        if (found) return found;
      }
    }
  } catch {
    /* not a Simple7702 call */
  }
  return null;
}

// So the baseline (where the class does not exist) reports a property failure instead of a TypeError.
function isInstance(value: unknown, cls: unknown): boolean {
  return typeof cls === 'function' && value instanceof (cls as new (...a: never[]) => unknown);
}

const idsKey = (ids: readonly (bigint | string)[]) => ids.map((x) => x.toString()).join(',');
const keyDerives = (key: Hex | undefined, signer: string) =>
  Boolean(key) && privateKeyToAccount(key!).address.toLowerCase() === signer.toLowerCase();

type Outcome = 'result' | 'error-with-batches' | 'error-before-anything-sent';

interface WireEvent {
  batch: number;
  signer: string;
}

async function runCase(c: Case, outcomes: Outcome[]): Promise<void> {
  // The mock chain: slips of one asset, unlocked ones of one creator, kept No take-back ones of 1 to 3.
  const amountUnit = UNIT[c.asset] > minSlipAmount(c.asset, c.vault) ? UNIT[c.asset] : minSlipAmount(c.asset, c.vault);
  const creator = privateKeyToAccount(generatePrivateKey()).address;
  const lockedCreatorList = Array.from({ length: c.lockedCreators }, (_x, i) =>
    i === 0 ? creator : privateKeyToAccount(generatePrivateKey()).address,
  );
  const total = c.unlocked + c.locked;
  const inputKeys = Array.from({ length: total }, () => generatePrivateKey());
  const slipIds = inputKeys.map((_k, i) => BigInt(100 + i));
  const chainSlips = new Map<bigint, ChainSlip>(
    inputKeys.map((k, i) => {
      const isLocked = i >= c.unlocked;
      return [
        slipIds[i]!,
        {
          amount: amountUnit * BigInt(c.multiples[i]!),
          asset: ASSETS[c.asset].address,
          creator: isLocked ? lockedCreatorList[(i - c.unlocked) % lockedCreatorList.length]! : creator,
          claimSigner: privateKeyToAccount(k).address,
          ...(isLocked ? { cancelLockedUntil: 9_999_999_999n, nonce: 1n } : {}),
        },
      ];
    }),
  );
  const paymentAmount =
    c.payment === 'zero'
      ? 0n
      : c.payment === 'all'
        ? [...chainSlips.values()].reduce((a, s) => a + s.amount, 0n)
        : amountUnit * BigInt(c.paymentUnits);

  // The plan the SDK will make (its own planner, same input order), to pick the failing batch and to name
  // each batch from what reaches the wire or a signer.
  const plan = planCombineSlipBuckets(
    slipIds.map((slipId) => {
      const s = chainSlips.get(slipId)!;
      return { slipId, asset: c.asset, amount: s.amount, creator: s.creator, cancelLockedUntil: s.cancelLockedUntil ?? 0n };
    }),
    { currentTimestampSec: CHAIN_TS, maxBatchSize: 10, allowSingleSlipBatch: paymentAmount > 0n },
  );
  const B = plan.batches.length;
  const planKeys = plan.batches.map((b) => idsKey(b.slips.map((s) => s.slipId)));
  const batchOfIds = new Map(planKeys.map((k, i) => [k, i]));
  const batchOfIdsHash = new Map(
    plan.batches.map((b, i) => [computeRearrangeSlipIdsHash(b.slips.map((s) => s.slipId)).toLowerCase(), i]),
  );
  const target = c.kind !== 'none' && B > 0 ? Math.min(B - 1, Math.floor(c.failAt * B)) : -1;
  const failsHere = (b: number) => b === target;

  // What the mocks did.
  const events: Array<{ kind: 'hook' | 'wire'; batch: number }> = [];
  const wire: WireEvent[] = [];
  const landedSigner = new Map<number, string>();
  const returnedHash = new Map<number, Hex>();
  const hooks: CombineBatchBeforeBroadcast[] = [];
  // Problems seen inside a mock are checked after the call: a throw there would only look like a failed send.
  const mockProblems: string[] = [];
  const onWire = (ids: readonly (bigint | string)[], signer: string): number => {
    const b = batchOfIds.get(idsKey(ids)) ?? -1;
    if (b < 0) mockProblems.push(`a batch that is not in the plan went on the wire (slips ${idsKey(ids)})`);
    wire.push({ batch: b, signer: signer.toLowerCase() });
    events.push({ kind: 'wire', batch: b });
    return b;
  };

  // Every input slip's claim signer: a local account whose signTypedData can refuse the failing batch.
  const slipInputs = inputKeys.map((key, i) => {
    const acct = privateKeyToAccount(key);
    return {
      slipId: slipIds[i]!,
      claimSigner: {
        ...acct,
        signTypedData: async (args: Parameters<typeof acct.signTypedData>[0]) => {
          const hash = String((args.message as { slipIdsHash?: Hex }).slipIdsHash ?? '').toLowerCase();
          const b = batchOfIdsHash.get(hash);
          if (c.kind === 'signer-refuses' && b !== undefined && failsHere(b)) {
            throw new Error('User rejected the request. (mock)');
          }
          return acct.signTypedData(args);
        },
      },
    };
  });

  const hookError = new Error('disk full: could not store the change key (mock)');
  const masterKey = c.withRecovery ? generatePrivateKey() : undefined;
  const paymasterKey = c.transport === 'paymaster' ? generatePrivateKey() : undefined;
  const restores: Array<() => void> = [skipPaymasterPollWait()];
  let usdcBalance: () => bigint = () => 50_000_000n;
  let ethBalance: () => bigint = () => 10n ** 18n;
  const transportOptions: Partial<CombineSlipsOptions> = {};

  switch (c.transport) {
    case 'relay': {
      const gateways = c.gateways === 2 ? ['https://relay-a.invalid', 'https://relay-b.invalid'] : ['https://relay-a.invalid'];
      const relay = scriptedRelay(
        (_n, body): RelayAnswer => {
          const b = onWire(body.slipIds as string[], String(body.newChangeSigner));
          if (!failsHere(b)) {
            const txHash = hashOf(`p220-relay-${b}`);
            landedSigner.set(b, String(body.newChangeSigner).toLowerCase());
            returnedHash.set(b, txHash);
            return { status: 200, body: { ok: true, txHash } };
          }
          switch (c.kind) {
            case 'relay-unavailable':
              return { status: c.relayStatus, body: { ok: false, error: 'Relay busy (mock)' } };
            case 'relay-rejected':
              return { status: c.relayStatus, body: { ok: false, error: 'Rearrange would fail on-chain: InvalidSlipStatus' } };
            case 'relay-rejected-said-not-sent':
              return { status: 400, body: { ok: false, error: 'Deadline too close', preBroadcast: true } };
            case 'relay-fails-after-send':
              // The relay broadcast the batch, then its answer failed.
              landedSigner.set(b, String(body.newChangeSigner).toLowerCase());
              if (c.afterSend === 'json-500') return { status: 500, body: { ok: false, error: 'internal' } };
              if (c.afterSend === 'html-502') return { status: 502, text: '<html>502</html>', contentType: 'text/html' };
              return { network: c.afterSend === 'abort' ? 'abort' : 'reset' };
            default:
              throw new Error(`kind ${c.kind} reached the relay`);
          }
        },
        { gateways },
      );
      transportOptions.relayClient = relay.client;
      if (c.relayAuth === 'human') transportOptions.mode = 'human';
      else transportOptions.partnerKey = 'partner-test-key';
      break;
    }
    case 'paymaster': {
      const scriptOf = (b: number): UserOpScript => {
        if (!failsHere(b)) return 'ok';
        if (c.kind === 'userop-still-pending') return 'pending';
        if (c.kind === 'bundler-answer-lost') return 'answer-lost';
        if (c.kind === 'userop-reverted') return 'reverted';
        return 'ok';
      };
      // UserOperation number n is batch n: every batch before the failing one sends exactly one.
      const bundler = scriptedBundler(scriptOf);
      restores.push(bundler.restore);
      usdcBalance = () => (c.kind === 'no-usdc-left-for-gas' && bundler.sent() >= target ? 50_000n : 50_000_000n);
      transportOptions.mode = 'agent';
      transportOptions.paymasterSignerKey = paymasterKey!;
      transportOptions.bundlerUrls = ['https://bundler-a.invalid/rpc'];
      transportOptions.bundlerFetch = async (url, init) => {
        const body = JSON.parse(String(init.body)) as { method: string; params: unknown[] };
        if (body.method === 'eth_sendUserOperation') {
          const found = rearrangeOnWire((body.params[0] as { callData: Hex }).callData);
          if (!found) mockProblems.push('a UserOperation without a rearrange call');
          const b = found ? onWire(found.slipIds, found.newChangeSigner) : -1;
          const script = scriptOf(b);
          if (found && script !== 'reverted') landedSigner.set(b, found.newChangeSigner.toLowerCase());
          if (script === 'ok') returnedHash.set(b, bundler.txHashOf(bundler.sent()));
        }
        return bundler.bundlerFetch(url, init);
      };
      break;
    }
    case 'wallet-client': {
      let sent = 0;
      let directStarts = 0;
      ethBalance = () => (c.kind === 'eth-under-self-gas-floor' && sent >= target ? MIN_SELF_GAS_BALANCE_WEI - 1n : 10n ** 18n);
      transportOptions.walletClient = {
        account: privateKeyToAccount(generatePrivateKey()),
        chain: base,
        sendTransaction: async (tx: { data: Hex }) => {
          const found = rearrangeOnWire(tx.data);
          if (!found) mockProblems.push('a wallet transaction without a rearrange call');
          const b = found ? onWire(found.slipIds, found.newChangeSigner) : -1;
          sent += 1;
          // The node takes the transaction in every case; the throwing one fails only on the way back.
          if (found) landedSigner.set(b, found.newChangeSigner.toLowerCase());
          if (failsHere(b) && c.kind === 'send-throws-after-accept') {
            throw new Error('nonce too low (mock, after the node took it)');
          }
          const hash = hashOf(`p220-wallet-${b}`);
          returnedHash.set(b, hash);
          return hash;
        },
      } as unknown as CombineSlipsOptions['walletClient'];
      if (c.kind === 'status-callback-throws') {
        transportOptions.onStatus = (msg) => {
          if (/directly on Base/.test(msg) && directStarts++ === target) throw new Error('status sink closed (mock)');
        };
      }
      break;
    }
    case 'direct-broadcast':
      transportOptions.directBroadcast = async (call) => {
        const found = rearrangeOnWire(call.data);
        if (!found) mockProblems.push('a direct broadcast without a rearrange call');
        const b = found ? onWire(found.slipIds, found.newChangeSigner) : -1;
        // A throwing broadcast callback may have sent the transaction already: count it as landed.
        if (found) landedSigner.set(b, found.newChangeSigner.toLowerCase());
        if (failsHere(b) && c.kind === 'send-throws-after-accept') throw new Error('user rejected in the wallet (mock)');
        const hash = hashOf(`p220-direct-${b}`);
        returnedHash.set(b, hash);
        return hash;
      };
      break;
  }

  const publicClient = opsPublicClient({
    vault: c.vault,
    slips: chainSlips,
    usdcBalance: () => usdcBalance(),
    ethBalance: () => ethBalance(),
  });

  let result: CombineSlipsResult | undefined;
  let error: unknown;
  try {
    result = await combineSlips({
      publicClient,
      vault: c.vault,
      chainTimestampSec: CHAIN_TS,
      slips: slipInputs as unknown as CombineSlipsOptions['slips'],
      ...(paymentAmount > 0n ? { paymentAmount, merchant: privateKeyToAccount(generatePrivateKey()).address } : {}),
      ...(masterKey ? { recoveryMasterKey: masterKey } : {}),
      ...(c.withHook
        ? {
            onBeforeBroadcast: (b: CombineBatchBeforeBroadcast) => {
              hooks.push(b);
              events.push({ kind: 'hook', batch: b.batchIndex });
              if (c.kind === 'hook-throws' && failsHere(b.batchIndex)) throw hookError;
            },
          }
        : {}),
      ...transportOptions,
    });
  } catch (err) {
    error = err;
  } finally {
    for (const r of restores.reverse()) r();
  }

  must(mockProblems.length === 0, mockProblems.join('; '));
  const wireSigner = new Map<number, string>();
  for (const w of wire) {
    const seen = wireSigner.get(w.batch);
    must(seen === undefined || seen === w.signer, `batch ${w.batch} went on the wire with two different change signers`);
    wireSigner.set(w.batch, w.signer);
  }
  const lastReached = target >= 0 ? target : B - 1;

  // 1. The main property: no key that controls a slip on the mock chain exists only inside the call.
  const handedBack = result ?? error;
  const reachable = reachableKeyAddresses(handedBack);
  for (const [b, signer] of landedSigner) {
    if (signer === ZERO) continue;
    must(
      reachable.has(signer),
      `the change key of batch ${b} (on the mock chain, signer ${getAddress(signer)}) is not in the ${result ? 'result' : 'thrown error'}`,
    );
  }

  // 2. Nothing after the failing batch reaches the wire; a batch that fails before the wire never reaches it.
  for (const w of wire) must(w.batch <= lastReached, `batch ${w.batch} went on the wire after batch ${target} failed`);
  if (target >= 0 && NEVER_ON_WIRE.has(c.kind)) {
    must(!wireSigner.has(target), `the failing batch ${target} went on the wire although ${c.kind} happens before the send`);
  }

  // 3. The hook saw each batch, in order, before that batch went on the wire.
  if (c.withHook) {
    must(
      idsKey(hooks.map((h) => BigInt(h.batchIndex))) === idsKey(Array.from({ length: lastReached + 1 }, (_x, i) => BigInt(i))),
      `the hook saw batches [${hooks.map((h) => h.batchIndex).join(',')}], expected 0..${lastReached}`,
    );
    for (const h of hooks) {
      const b = h.batchIndex;
      must(h.batchCount === B, `the hook said ${h.batchCount} batches, the plan has ${B}`);
      must(idsKey(h.consumedSlipIds) === planKeys[b], `the hook of batch ${b} named other slips than the plan`);
      const hookAt = events.findIndex((e) => e.kind === 'hook' && e.batch === b);
      const wireAt = events.findIndex((e) => e.kind === 'wire' && e.batch === b);
      must(wireAt === -1 || hookAt < wireAt, `batch ${b} went on the wire before the hook saw its change key`);
      const signer = h.newChangeSigner.toLowerCase();
      if (wireSigner.has(b)) must(wireSigner.get(b) === signer, `the hook of batch ${b} named another change signer than the wire`);
      if (signer !== ZERO) must(keyDerives(h.newChangePrivateKey, signer), `the hook of batch ${b} got no key for its change signer`);
    }
  }

  if (result) {
    must(target < 0, `kind ${c.kind} on batch ${target} of ${B} returned a result`);
    must(result.executedBatches.length === B, `the result has ${result.executedBatches.length} of ${B} batches`);
    result.executedBatches.forEach((e, b) => {
      must(e.txHash === returnedHash.get(b), `the result's hash of batch ${b} is not the one the transport returned`);
      must(e.newChangeSigner.toLowerCase() === wireSigner.get(b), `the result's change signer of batch ${b} is not the one on the wire`);
      if (wireSigner.get(b) !== ZERO) must(keyDerives(e.newChangePrivateKey, e.newChangeSigner), `the result has no key for batch ${b}`);
    });
    outcomes.push('result');
    return;
  }
  must(error !== undefined, 'combineSlips neither returned nor threw');

  // 4. Batch 1 failed before anything of this call was handed to a transport: the error goes out unchanged.
  if (target === 0 && (c.kind === 'hook-throws' || c.kind === 'signer-refuses')) {
    must(wire.length === 0, 'something went on the wire although batch 1 failed before its send');
    if (c.kind === 'hook-throws') must(error === hookError, 'the hook error did not reach the caller unchanged');
    outcomes.push('error-before-anything-sent');
    return;
  }

  // 5. Otherwise the error carries every batch done so far, and the failing batch's key.
  must(
    isInstance(error, OperationOutcomeUnknownError),
    `the failure of batch ${target} of ${B} is ${(error as Error)?.name ?? typeof error}, not OperationOutcomeUnknownError`,
  );
  const e = error as OperationOutcomeUnknownError;
  must(e.operation === 'combine', `error.operation is ${e.operation}`);
  must(e.batchIndex === target && e.batchCount === B, `error says batch ${String(e.batchIndex)} of ${String(e.batchCount)}, expected ${target} of ${B}`);
  must(e.completedBatches.length === target, `error.completedBatches has ${e.completedBatches.length}, expected ${target}`);
  e.completedBatches.forEach((done, b) => {
    must(idsKey(done.consumedSlipIds) === planKeys[b], `completed batch ${b} names other slips than the plan`);
    must(done.txHash === returnedHash.get(b), `the hash of completed batch ${b} is not the one the transport returned`);
    must(done.newChangeSigner.toLowerCase() === wireSigner.get(b), `completed batch ${b} names another change signer than the wire`);
    if (wireSigner.get(b) !== ZERO) {
      must(keyDerives(done.newChangePrivateKey, done.newChangeSigner), `completed batch ${b} carries no key for its change signer`);
    }
  });
  const failedSigner = e.newSigner.toLowerCase();
  if (wireSigner.has(target)) must(failedSigner === wireSigner.get(target), 'error.newSigner is not the change signer that went on the wire');
  const hookOfTarget = hooks.find((h) => h.batchIndex === target);
  if (hookOfTarget) must(failedSigner === hookOfTarget.newChangeSigner.toLowerCase(), 'error.newSigner is not the one the hook saw');
  if (failedSigner !== ZERO) must(keyDerives(e.newPrivateKey, failedSigner), 'the error carries no key for the failing batch');
  if (landedSigner.has(target)) {
    must(e.definitePreBroadcast === false, `the error says nothing was sent, yet batch ${target} landed on the mock chain`);
  }

  // 6. Printing the error shows no key.
  const secrets = [
    ...inputKeys,
    ...(masterKey ? [masterKey] : []),
    ...(paymasterKey ? [paymasterKey] : []),
    ...(e.newPrivateKey ? [e.newPrivateKey] : []),
    ...e.completedBatches.flatMap((d) => (d.newChangePrivateKey ? [d.newChangePrivateKey] : [])),
    ...hooks.flatMap((h) => (h.newChangePrivateKey ? [h.newChangePrivateKey] : [])),
  ];
  const printed = channelsThatPrint(e, secrets);
  must(printed.length === 0, `printing the error shows a key through: ${printed.join(', ')}`);
  outcomes.push('error-with-batches');
}

describe('F-CLIENT-220 property: no change key of a landed combine batch stays inside the call', () => {
  it('F-CLIENT-220 property: for 200 generated combine plans and failures, the error carries the change key and hash of every batch done and the failing batch key, the hook saw each key before its batch was sent, and no landed change slip has a key only inside the call', async () => {
    const outcomes: Outcome[] = [];
    const report = await runProperty({
      name: 'F-CLIENT-220 property',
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
    const shapes = tally(
      report.cases.map((c) =>
        c.payment !== 'zero' ? `payment ${c.payment}` : c.locked > 0 && c.lockedCreators > 1 ? 'several creator groups' : 'one creator group',
      ),
      ['payment part', 'payment all', 'one creator group', 'several creator groups'],
    );
    const recovery = tally(report.cases.map((c) => (c.withRecovery ? 'recoveryMasterKey' : 'no recoveryMasterKey')), [
      'recoveryMasterKey',
      'no recoveryMasterKey',
    ]);
    const outcomeTally = tally(outcomes, ['result', 'error-with-batches', 'error-before-anything-sent']);
    console.log(
      `F-CLIENT-220 property: ${report.ran} case(s), seed 0x${SEED.toString(16)}\n` +
        `failure kinds:\n${kinds.table}\ntransports:\n${transports.table}\nplans:\n${shapes.table}\n${recovery.table}\n` +
        `outcomes:\n${outcomeTally.table}`,
    );

    expect(report.failures, report.failures.slice(0, 5).join('\n\n')).toEqual([]);
    // A replay (SDK_PROPERTY_CASE) runs one case and then fails here on purpose: the suite never passes on less.
    expect(report.ran, 'SDK_PROPERTY_CASE is set: only the replayed case ran').toBe(CASES);
    expect(report.ran).toBeGreaterThanOrEqual(200);
    expect(kinds.missing, 'failure kinds never generated').toEqual([]);
    expect(transports.missing, 'transports never generated').toEqual([]);
    expect(pairs.missing, 'transport and failure pairs never generated').toEqual([]);
    expect(shapes.missing, 'plan shapes never generated').toEqual([]);
    expect(recovery.missing).toEqual([]);
    expect(outcomeTally.missing, 'outcome classes never reached').toEqual([]);
    // The run takes 15 to 25 s on its own and up to 30 s inside the whole suite; the limit leaves room for a
    // loaded machine, so the suite gives the same result on every run.
  }, 60_000);
});
