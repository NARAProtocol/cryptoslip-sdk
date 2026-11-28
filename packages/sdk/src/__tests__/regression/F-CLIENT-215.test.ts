// PoC for F-CLIENT-215 (run sdk-mcp-2026-11-22). Runs from packages/sdk/src/__tests__/_poc/ (poc_run copies it there).
//
// Claim under test: keepSlip, splitAndPay and combineSlips generate a random new claim key (keep) or change key
// (split, combine) when the caller passes no key and no recoveryMasterKey (operations.ts:489-493, 1024-1028,
// 1512-1516). The key is handed back only in the returned value (operations.ts:591-602, 1129-1143, 1613-1631).
// When the transport throws after the request went out (a relay that answers HTTP 5xx, which the SDK itself marks
// as "maybe broadcast": paymaster.ts:1087-1094, definitePreBroadcast = false), the key is dropped.
//
// Secure behaviour asserted, per operation, with NO hook and NO recovery key passed (the README recipe at
// packages/sdk/README.md:112-130 passes neither): if the SDK sent an operation that moves value to a key it made,
// the caller can still reach that key afterwards, through the returned value or the thrown error (own properties,
// causes, nested objects). A fix that refuses before the first network send also passes, because nothing went out.
//
// Mode: the record's attack sequence uses mode 'human'. The README recipe passes no mode; at the baseline that
// comes out as 'agent' (paymaster.ts:1177-1188), which skips the relay for operations >= $0.10 (paymaster.ts:1191-1209),
// so the README recipe exactly as written sends nothing. Scenario 0 records that as a control; it counts as secure.
//
// All chain and relay interaction is mocked. The relay client is the real RelayGatewayClient with a mock fetchFn.
// No key is ever printed: the failure message shows addresses, amounts, statuses and counts only.

import { getAddress, type Address, type Hex, type PublicClient } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { expect, it } from 'vitest';
import { SlipStatus, USDC_BASE_ADDRESS } from '../../constants.js';
import { combineSlips, keepSlip, splitAndPay } from '../../operations.js';
import { RelayGatewayClient } from '../../paymaster.js';

const CHAIN_TS = 1_795_000_000;
const MERCHANT: Address = '0x1111111111111111111111111111111111111199';

interface MockSlip {
  amount: bigint;
  creator: Address;
  claimSigner: Address;
}

function mockPublicClient(slips: Map<bigint, MockSlip>): PublicClient {
  return {
    getBlock: async () => ({ timestamp: BigInt(CHAIN_TS) }),
    getBalance: async () => 0n,
    getCode: async () => '0x',
    waitForTransactionReceipt: async () => {
      throw new Error('waitForTransactionReceipt must not be reached in this PoC');
    },
    readContract: async ({ functionName, args }: { functionName: string; args?: readonly unknown[] }) => {
      const id = BigInt((args?.[0] as bigint) ?? 0n);
      const s = slips.get(id);
      if (!s) throw new Error(`Unexpected slip id ${id}`);
      if (functionName === 'slips') {
        return [USDC_BASE_ADDRESS, s.amount, CHAIN_TS - 100_000, 0n, s.creator, s.claimSigner, SlipStatus.ACTIVE] as const;
      }
      if (functionName === 'nonces') return 0n;
      if (functionName === 'refundBeneficiary') return s.creator;
      if (functionName === 'refundFeeRequired') return false;
      throw new Error(`Unexpected readContract: ${functionName}`);
    },
  } as unknown as PublicClient;
}

interface RelayCall {
  path: string;
  newSigner: Address | null;
}

// A relay that receives the request (and, for all the SDK can tell, broadcast it) and then answers HTTP 502.
function relayThatAnswers502(calls: RelayCall[]): RelayGatewayClient {
  const fetchFn = (async (url: string, init: { body?: unknown }) => {
    const body = JSON.parse(String(init.body)) as Record<string, unknown>;
    const signer = (body.newClaimSigner ?? body.newChangeSigner ?? null) as string | null;
    calls.push({ path: new URL(url).pathname, newSigner: signer ? getAddress(signer) : null });
    return new Response(JSON.stringify({ ok: false, error: 'upstream gateway timeout after broadcast' }), {
      status: 502,
      headers: { 'content-type': 'application/json' },
    });
  }) as unknown as typeof fetch;
  return new RelayGatewayClient({ gatewayUrls: ['https://relay-a.invalid'], fetchFn });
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

interface ScenarioResult {
  name: string;
  valueMoved: string;
  relayCalls: RelayCall[];
  outcome: string;
  lostSigners: Address[];
}

async function runScenario(
  name: string,
  valueMoved: string,
  calls: RelayCall[],
  op: () => Promise<unknown>,
): Promise<ScenarioResult> {
  let handed: unknown;
  let outcome: string;
  try {
    handed = await op();
    outcome = 'returned normally';
  } catch (err) {
    handed = err;
    const e = err as { name?: string; message?: string; definitePreBroadcast?: unknown; statusCode?: unknown };
    outcome = `threw ${e?.name}: "${e?.message}" (definitePreBroadcast=${String(e?.definitePreBroadcast)}, statusCode=${String(e?.statusCode)})`;
  }
  const keyed = addressesWithReachableKey(reachableStrings(handed));
  const lostSigners = calls
    .map((c) => c.newSigner)
    .filter((a): a is Address => a !== null && !keyed.has(a.toLowerCase()));
  return { name, valueMoved, relayCalls: calls, outcome, lostSigners };
}

it('F-CLIENT-215: when keepSlip, splitAndPay or combineSlips sends an operation and the relay then fails, the caller still holds the new claim or change key the SDK generated', async () => {
  const creator = privateKeyToAccount(generatePrivateKey()).address;
  const results: ScenarioResult[] = [];

  // ---------------- Scenario 0 (control): README recipe exactly as written (no mode) -----------------------------
  {
    const holderKey = generatePrivateKey();
    const calls: RelayCall[] = [];
    const publicClient = mockPublicClient(
      new Map([[1n, { amount: 1_000_000n, creator, claimSigner: privateKeyToAccount(holderKey).address }]]),
    );
    const relayClient = relayThatAnswers502(calls);
    results.push(
      await runScenario('0 keepSlip, README recipe as written (no mode)', '1000000 USDC units', calls, () =>
        keepSlip({ publicClient, relayClient, slipId: 1n, claimSigner: holderKey, chainTimestampSec: CHAIN_TS }),
      ),
    );
  }

  // ---------------- Scenario A: keepSlip, first keep, mode 'human' (record step 5) --------------------------------
  {
    const holderKey = generatePrivateKey();
    const calls: RelayCall[] = [];
    const publicClient = mockPublicClient(
      new Map([[2n, { amount: 1_000_000n, creator, claimSigner: privateKeyToAccount(holderKey).address }]]),
    );
    const relayClient = relayThatAnswers502(calls);
    results.push(
      await runScenario('A keepSlip, mode human, relay 502', '1000000 USDC units (whole kept slip)', calls, () =>
        keepSlip({
          publicClient,
          relayClient,
          slipId: 2n,
          claimSigner: holderKey,
          mode: 'human',
          chainTimestampSec: CHAIN_TS,
        }),
      ),
    );
  }

  // ---------------- Scenario B: splitAndPay, 400000 of 1000000 to a merchant, mode 'human' ------------------------
  {
    const holderKey = generatePrivateKey();
    const calls: RelayCall[] = [];
    const publicClient = mockPublicClient(
      new Map([[3n, { amount: 1_000_000n, creator, claimSigner: privateKeyToAccount(holderKey).address }]]),
    );
    const relayClient = relayThatAnswers502(calls);
    results.push(
      await runScenario('B splitAndPay, mode human, relay 502', '600000 USDC units (change slip)', calls, () =>
        splitAndPay({
          publicClient,
          relayClient,
          slipId: 3n,
          claimSigner: holderKey,
          paymentAmount: 400_000n,
          merchant: MERCHANT,
          mode: 'human',
          chainTimestampSec: CHAIN_TS,
        }),
      ),
    );
  }

  // ---------------- Scenario C: combineSlips, 2 slips of 1000000 (one batch), mode 'human' ------------------------
  {
    const keyA = generatePrivateKey();
    const keyB = generatePrivateKey();
    const calls: RelayCall[] = [];
    const publicClient = mockPublicClient(
      new Map([
        [4n, { amount: 1_000_000n, creator, claimSigner: privateKeyToAccount(keyA).address }],
        [5n, { amount: 1_000_000n, creator, claimSigner: privateKeyToAccount(keyB).address }],
      ]),
    );
    const relayClient = relayThatAnswers502(calls);
    results.push(
      await runScenario('C combineSlips (2 slips), mode human, relay 502', '1990000 USDC units (change slip)', calls, () =>
        combineSlips({
          publicClient,
          relayClient,
          slips: [
            { slipId: 4n, claimSigner: keyA },
            { slipId: 5n, claimSigner: keyB },
          ],
          mode: 'human',
          chainTimestampSec: CHAIN_TS,
        }),
      ),
    );
  }

  // Detector self-check: a key carried on an error (as a corrected SDK might do) must be found.
  {
    const k = generatePrivateKey();
    const e = Object.assign(new Error('control'), { generated: { newClaimPrivateKey: k } });
    expect(addressesWithReachableKey(reachableStrings(e)).has(privateKeyToAccount(k).address.toLowerCase())).toBe(true);
  }

  // Sanity: every relay request of scenarios A-C must have carried a decodable new signer, or the check means nothing.
  for (const r of results) {
    for (const c of r.relayCalls) {
      expect(c.newSigner, `relay request in scenario "${r.name}" carried no new signer`).not.toBeNull();
    }
  }

  const report = results
    .map((r) =>
      [
        `  Scenario ${r.name}`,
        `    relay requests sent: ${r.relayCalls.length}${r.relayCalls
          .map((c) => `\n      - POST ${c.path}, value moves to new signer ${c.newSigner}`)
          .join('')}`,
        `    value at stake: ${r.valueMoved}`,
        `    call outcome: ${r.outcome}`,
        `    new signers whose key the caller can NOT reach: ${r.lostSigners.length ? r.lostSigners.join(', ') : 'none'}`,
      ].join('\n'),
    )
    .join('\n');

  const lost = results.reduce((n, r) => n + r.lostSigners.length, 0);
  expect(
    lost,
    `expected every operation the SDK sent to leave the generated key with the caller, but ${lost} key(s) were dropped:\n${report}\n`,
  ).toBe(0);
});
