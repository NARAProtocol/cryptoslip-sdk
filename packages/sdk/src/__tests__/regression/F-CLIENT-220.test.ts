// PoC for F-CLIENT-220 (run sdk-mcp-2026-11-22). Runs from packages/sdk/src/__tests__/_poc/ (poc_run copies it there).
//
// Claim under test: combineSlips runs one rearrangeAndPayWithPermits per planned batch (operations.ts:1447-1624).
// Each batch gets a random change key when no recoveryMasterKey is passed (operations.ts:1512-1516), and the batch
// record with that key is pushed to a local array (operations.ts:1613-1623) that is returned only after the whole
// loop (operations.ts:1626-1631). If batch 2 fails in the transport (paymaster.ts:1402-1404), the call throws and
// the change key of batch 1, which already reached the chain, is gone.
//
// Secure behaviour asserted: for every batch the relay accepted (HTTP 200 with a tx hash), the caller can still reach
// (a) that tx hash and (b) the private key of that batch's newChangeSigner, through anything the call hands back:
// the returned value, the thrown error (all own properties, causes, nested objects), or the arguments of a
// pre-broadcast hook a corrected SDK might offer (the baseline ignores the unknown options). A fix that refuses
// before the first send also passes, because then nothing reached the chain.
//
// Setup (record steps 1-5): 12 active unlocked USDC slips of 1000000 units, same creator; partnerKey (so the relay
// tier is allowed, paymaster.ts:1177-1179, 1221-1229); a real RelayGatewayClient with two gateways whose mock
// fetchFn answers 200 + hash to the first request and 429 to every later one. No paymaster key and no wallet,
// so the paymaster and direct tiers are skipped.
// No key is ever printed: the failure message shows addresses, amounts, shortened hashes and counts only.

import {
  encodeAbiParameters,
  encodeEventTopics,
  getAddress,
  keccak256,
  stringToHex,
  type Address,
  type Hex,
  type PublicClient,
} from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { expect, it } from 'vitest';
import { CRYPTO_SLIP_VAULT_V32_ABI } from '../../abi.js';
import { SlipStatus, USDC_BASE_ADDRESS, vaultAddress, ZERO_ADDRESS } from '../../constants.js';
import { combineSlips, type CombineSlipsOptions } from '../../operations.js';
import { RelayGatewayClient } from '../../paymaster.js';

const CHAIN_TS = 1_795_000_000;
const SLIP_UNITS = 1_000_000n; // $1.00 USDC each
const SLIP_COUNT = 12;
const FIRST_SLIP_ID = 501n;
const CHANGE_SLIP_ID_BATCH1 = 9001n;

interface AcceptedBatch {
  slipIds: string[];
  newChangeSigner: Address;
  txHash: Hex;
}

// Collect every string reachable from what the caller got back (errors included: own props, cause, nested objects).
function reachableStrings(root: unknown): string[] {
  const out: string[] = [];
  const seen = new Set<unknown>();
  const walk = (v: unknown, depth: number): void => {
    if (depth > 14 || v === null || v === undefined) return;
    if (typeof v === 'string') {
      out.push(v);
      return;
    }
    if (typeof v === 'bigint' || typeof v === 'number' || typeof v === 'boolean') return;
    if (typeof v !== 'object') return;
    if (seen.has(v)) return;
    seen.add(v);
    if (v instanceof Map) {
      for (const [k, val] of v) {
        walk(k, depth + 1);
        walk(val, depth + 1);
      }
      return;
    }
    if (v instanceof Set) {
      for (const val of v) walk(val, depth + 1);
      return;
    }
    for (const key of Object.getOwnPropertyNames(v)) {
      let val: unknown;
      try {
        val = (v as Record<string, unknown>)[key];
      } catch {
        continue;
      }
      walk(val, depth + 1);
    }
  };
  walk(root, 0);
  return out;
}

// Addresses whose private key appears (as a bounded 64-hex run, with or without 0x) in the reachable strings.
function addressesWithReachableKey(strings: readonly string[]): Set<string> {
  const found = new Set<string>();
  const re = /(?<![0-9a-fA-F])([0-9a-fA-F]{64})(?![0-9a-fA-F])/g;
  for (const s of strings) {
    for (const m of s.matchAll(re)) {
      try {
        found.add(privateKeyToAccount(`0x${m[1]!}` as Hex).address.toLowerCase());
      } catch {
        /* not a valid secp256k1 scalar */
      }
    }
  }
  return found;
}

it('F-CLIENT-220: when combineSlips fails on a later batch, the caller still gets the tx hash and the change key of every batch already sent', async () => {
  const creator = privateKeyToAccount(generatePrivateKey()).address;
  const holderKeys = Array.from({ length: SLIP_COUNT }, () => generatePrivateKey());
  const slipIds = holderKeys.map((_, i) => FIRST_SLIP_ID + BigInt(i));
  const signerOf = new Map(slipIds.map((id, i) => [id, privateKeyToAccount(holderKeys[i]!).address]));
  const vAddr = vaultAddress('v33');

  // ---------------- Relay: 200 + hash for the first request, 429 for every later one (both gateways) ----------
  const accepted: AcceptedBatch[] = [];
  const relayRequests: { gateway: string; path: string; status: number; slipCount: number }[] = [];
  const fetchFn = (async (url: string, init: { body?: unknown }) => {
    const body = JSON.parse(String(init.body)) as { slipIds: string[]; newChangeSigner: string };
    const u = new URL(url);
    if (accepted.length === 0) {
      const txHash = keccak256(stringToHex('f-client-220-batch-1'));
      accepted.push({ slipIds: body.slipIds, newChangeSigner: getAddress(body.newChangeSigner), txHash });
      relayRequests.push({ gateway: u.host, path: u.pathname, status: 200, slipCount: body.slipIds.length });
      return new Response(JSON.stringify({ ok: true, txHash }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    relayRequests.push({ gateway: u.host, path: u.pathname, status: 429, slipCount: body.slipIds.length });
    return new Response(JSON.stringify({ ok: false, error: 'Too many requests, try again later' }), {
      status: 429,
      headers: { 'content-type': 'application/json' },
    });
  }) as unknown as typeof fetch;
  const relayClient = new RelayGatewayClient({
    gatewayUrls: ['https://relay-a.invalid', 'https://relay-b.invalid'],
    partnerKey: 'poc-partner',
    fetchFn,
  });

  // ---------------- Chain: 12 active unlocked USDC slips; batch 1 receipt carries SlipsRearrangedAndPaid -------
  const publicClient = {
    getBlock: async () => ({ timestamp: BigInt(CHAIN_TS) }),
    getBalance: async () => 0n,
    getCode: async () => '0x',
    readContract: async ({ functionName, args }: { functionName: string; args?: readonly unknown[] }) => {
      const id = BigInt((args?.[0] as bigint) ?? 0n);
      const signer = signerOf.get(id);
      if (!signer) throw new Error(`Unexpected slip id ${id}`);
      if (functionName === 'slips') {
        return [USDC_BASE_ADDRESS, SLIP_UNITS, CHAIN_TS - 100_000, 0n, creator, signer, SlipStatus.ACTIVE] as const;
      }
      if (functionName === 'nonces') return 0n;
      if (functionName === 'refundBeneficiary') return creator;
      if (functionName === 'refundFeeRequired') return false;
      throw new Error(`Unexpected readContract: ${functionName}`);
    },
    waitForTransactionReceipt: async ({ hash }: { hash: Hex }) => {
      const b = accepted.find((a) => a.txHash === hash);
      if (!b) throw new Error('receipt for unknown hash');
      const total = SLIP_UNITS * BigInt(b.slipIds.length);
      const change = total - (total * 50n + 9_999n) / 10_000n;
      return {
        transactionHash: hash,
        blockNumber: 28_000_000n,
        status: 'success',
        logs: [
          {
            address: vAddr,
            topics: encodeEventTopics({
              abi: CRYPTO_SLIP_VAULT_V32_ABI,
              eventName: 'SlipsRearrangedAndPaid',
              args: { changeSlipId: CHANGE_SLIP_ID_BATCH1, merchant: ZERO_ADDRESS },
            }),
            data: encodeAbiParameters(
              [{ type: 'uint256[]' }, { type: 'uint256' }, { type: 'uint256' }],
              [b.slipIds.map((s) => BigInt(s)), 0n, change],
            ),
          },
        ],
      };
    },
  } as unknown as PublicClient;

  // Optional hooks a corrected SDK might offer; the baseline ignores unknown options.
  const hookArgs: unknown[] = [];
  const mk = () => (...a: unknown[]) => {
    hookArgs.push(a);
  };

  const options = {
    publicClient,
    slips: slipIds.map((id, i) => ({ slipId: id, claimSigner: holderKeys[i]! })),
    partnerKey: 'poc-partner',
    relayClient,
    chainTimestampSec: CHAIN_TS,
    onBeforeBroadcast: mk(),
    onBatchPrepared: mk(),
    onBatchBroadcast: mk(),
    onBatchExecuted: mk(),
  } as unknown as CombineSlipsOptions;

  let handed: unknown[];
  let outcome: string;
  try {
    const res = await combineSlips(options);
    handed = [res, hookArgs];
    outcome = 'returned normally';
  } catch (err) {
    handed = [err, hookArgs];
    const e = err as { name?: string; message?: string };
    outcome = `threw ${e?.name}: "${e?.message}"`;
  }

  const strings = reachableStrings(handed);
  const joined = strings.join('\n').toLowerCase();
  const keyed = addressesWithReachableKey(strings);
  const missingHashes = accepted.filter((b) => !joined.includes(b.txHash.toLowerCase()));
  const missingKeys = accepted.filter((b) => !keyed.has(b.newChangeSigner.toLowerCase()));

  // Detector self-check: a key and hash carried on an error (as a corrected SDK might do) must be found.
  {
    const k = generatePrivateKey();
    const h = keccak256(stringToHex('control'));
    const e = Object.assign(new Error('control'), { executedBatches: [{ txHash: h, newChangePrivateKey: k }] });
    const s = reachableStrings([e]);
    expect(addressesWithReachableKey(s).has(privateKeyToAccount(k).address.toLowerCase())).toBe(true);
    expect(s.join('\n').toLowerCase().includes(h.toLowerCase())).toBe(true);
  }

  // Sanity: the scenario must have reached the state the record describes, or the check below means nothing.
  // (If a corrected SDK refuses before the first send, accepted is empty and the check below passes.)
  if (accepted.length > 0) {
    expect(accepted[0]!.newChangeSigner, 'batch 1 carried no change signer').not.toBe(getAddress(ZERO_ADDRESS));
  }

  const short = (h: Hex) => `${h.slice(0, 12)}...${h.slice(-6)}`;
  const report = [
    `  input: ${SLIP_COUNT} active unlocked USDC slips of ${SLIP_UNITS} units (ids ${slipIds[0]}..${slipIds[slipIds.length - 1]}), creator ${creator}`,
    `  relay requests (${relayRequests.length}):`,
    ...relayRequests.map((r) => `    - ${r.gateway}${r.path}: ${r.slipCount} slips -> HTTP ${r.status}`),
    `  batches accepted by the relay (${accepted.length}):`,
    ...accepted.map((b) => {
      const total = SLIP_UNITS * BigInt(b.slipIds.length);
      const change = total - (total * 50n + 9_999n) / 10_000n;
      return `    - ${b.slipIds.length} slips (${total} units) consumed; change slip #${CHANGE_SLIP_ID_BATCH1} of ${change} units owned by newChangeSigner ${b.newChangeSigner}; tx ${short(b.txHash)}`;
    }),
    `  call outcome: ${outcome}`,
    `  accepted batches whose tx hash is NOT handed back: ${missingHashes.length ? missingHashes.map((b) => short(b.txHash)).join(', ') : 'none'}`,
    `  accepted batches whose change key is NOT handed back: ${missingKeys.length ? missingKeys.map((b) => b.newChangeSigner).join(', ') : 'none'}`,
  ].join('\n');

  const lost = missingHashes.length + missingKeys.length;
  expect(
    lost,
    `expected every batch already sent to leave its tx hash and change key with the caller, but ${lost} item(s) were dropped:\n${report}\n`,
  ).toBe(0);
});
