// PoC for F-CLIENT-202 (run sdk-mcp-2026-11-22). Runs from packages/sdk/src/__tests__/_poc/ (poc_run copies it there).
//
// Claim under test: executeBatchPayoutSlips (packages/sdk/src/batch.ts:2500) keeps the prepared slips, and so the
// only copy of their SDK-generated claim keys, in a local variable (batch.ts:2525) and returns them only at the end
// (batch.ts:2608). A throw after a transaction reached the chain drops those keys.
//
// Secure behaviour asserted: for every transaction the SDK broadcast, the caller can still reach (a) its hash and
// (b) the claim key of every slip it minted, through anything the call hands back: the resolved value, the thrown
// error (all own properties and causes), or the arguments of a pre-broadcast hook. A fix that refuses before the
// first broadcast also passes, because then nothing reached the chain.
//
// Two scenarios, both through the real executeBatchPayoutSlips code path, with mock clients only:
//   A. The record's attack sequence: [USDC with No take-back, ETH], raw-key signer, NO walletClient.
//      The USDC Multicall goes out through the Circle paymaster path (batch.ts:2545-2565) and confirms; the ETH
//      transaction then throws "walletClient ... is required" (batch.ts:2574-2577).
//   B. Same items with a walletClient. Both transactions are sent; the receipt wait of the second one rejects
//      (an RPC timeout), batch.ts:2596.
// No key is ever printed: the failure message shows addresses, amounts, hashes and counts only.

import {
  decodeFunctionData,
  keccak256,
  stringToHex,
  type Address,
  type Hex,
  type PublicClient,
} from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { base } from 'viem/chains';
import { expect, it } from 'vitest';
import { CRYPTO_SLIP_VAULT_V32_ABI, MULTICALL3_ABI, SIMPLE_7702_ACCOUNT_ABI } from '../../abi.js';
import { executeBatchPayoutSlips, type ExecuteBatchPayoutOptions } from '../../batch.js';

const USDC_UNITS = 1_000_000n; // $1.00 USDC
const ETH_WEI = 5_000_000_000_000n; // 0.000005 ETH
const CHAIN_TS = 1_795_000_000;

interface Broadcast {
  label: string;
  hash: Hex;
  claimSigners: Address[];
}

// Pull every claimSigner out of calldata that the SDK put on the wire (vault call, Multicall3, Simple7702 wrapper).
function claimSignersIn(data: Hex, depth = 0): Address[] {
  if (depth > 4) return [];
  try {
    const d = decodeFunctionData({ abi: CRYPTO_SLIP_VAULT_V32_ABI, data });
    if (d.functionName === 'mintSlipETHWithEscrow') return [(d.args as readonly unknown[])[0] as Address];
    if (
      d.functionName === 'mintSlipERC20WithAuthorization' ||
      d.functionName === 'mintSlipERC20WithPermit'
    ) {
      const p = (d.args as readonly unknown[])[0] as { claimSigner: Address };
      return [p.claimSigner];
    }
  } catch {
    /* not a vault call */
  }
  try {
    const d = decodeFunctionData({ abi: MULTICALL3_ABI, data });
    if (d.functionName === 'aggregate3') {
      const calls = (d.args as readonly unknown[])[0] as readonly { callData: Hex }[];
      return calls.flatMap((c) => claimSignersIn(c.callData, depth + 1));
    }
  } catch {
    /* not a Multicall3 call */
  }
  try {
    const d = decodeFunctionData({ abi: SIMPLE_7702_ACCOUNT_ABI, data });
    if (d.functionName === 'execute') {
      return claimSignersIn((d.args as readonly unknown[])[2] as Hex, depth + 1);
    }
    if (d.functionName === 'executeBatch') {
      const calls = (d.args as readonly unknown[])[0] as readonly { data: Hex }[];
      return calls.flatMap((c) => claimSignersIn(c.data, depth + 1));
    }
  } catch {
    /* not a Simple7702 call */
  }
  return [];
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
    if (typeof v !== 'object' && typeof v !== 'function') return;
    if (typeof v === 'function') return;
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
  broadcasts: Broadcast[];
  outcome: string;
  missingHashes: Hex[];
  missingKeysFor: Address[];
}

function judge(name: string, broadcasts: Broadcast[], outcome: string, handedBack: unknown[]): ScenarioResult {
  const strings = reachableStrings(handedBack);
  const joined = strings.join('\n').toLowerCase();
  const keyed = addressesWithReachableKey(strings);
  const missingHashes = broadcasts.map((b) => b.hash).filter((h) => !joined.includes(h.toLowerCase()));
  const missingKeysFor = broadcasts
    .flatMap((b) => b.claimSigners)
    .filter((a) => !keyed.has(a.toLowerCase()));
  return { name, broadcasts, outcome, missingHashes, missingKeysFor };
}

// Optional hooks a corrected SDK might offer; the baseline ignores unknown options.
function hookCatcher(): { hooks: Record<string, (...a: unknown[]) => void>; args: unknown[] } {
  const args: unknown[] = [];
  const mk = () => (...a: unknown[]) => {
    args.push(a);
  };
  return {
    hooks: {
      onBeforeBroadcast: mk(),
      onPrepared: mk(),
      onBroadcast: mk(),
      onTransactionConfirmed: mk(),
    },
    args,
  };
}

it('F-CLIENT-202: when a batch payout throws after a transaction reached the chain, the caller still gets the claim keys and hashes of every slip already sent', async () => {
  const results: ScenarioResult[] = [];

  // ---------------- Scenario A: the record's sequence (paymaster USDC, then ETH with no walletClient) ------------
  {
    const signerKey = generatePrivateKey();
    const broadcasts: Broadcast[] = [];
    const confirmedHash = keccak256(stringToHex('f-client-202-A-usdc-multicall-confirmed'));
    const publicClient = {
      readContract: async ({ functionName }: { functionName: string }) => {
        if (functionName === 'balanceOf') return 5_000_000n; // $5.00 USDC: covers $1.00 slip + paymaster fee
        if (functionName === 'nonces') return 0n;
        if (functionName === 'getNonce') return 0n;
        if (functionName === 'paused') return false;
        throw new Error(`Unexpected readContract: ${functionName}`);
      },
      getCode: async () => '0x',
      getTransactionCount: async () => 0,
      estimateFeesPerGas: async () => ({ maxFeePerGas: 10_000_000n, maxPriorityFeePerGas: 1_000_000n }),
      getBlock: async () => ({ timestamp: BigInt(CHAIN_TS) }),
      waitForTransactionReceipt: async ({ hash }: { hash: Hex }) => ({
        transactionHash: hash,
        blockNumber: 28_000_000n,
        status: 'success',
        logs: [],
      }),
    } as unknown as PublicClient;

    const bundlerFetch = async (_url: string, init: { body?: unknown }) => {
      const body = JSON.parse(String(init.body)) as { method: string; params: unknown[] };
      const reply = (result: unknown) => new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result }));
      if (body.method === 'pimlico_getUserOperationGasPrice') {
        return reply({ fast: { maxFeePerGas: '0x1dcd6500', maxPriorityFeePerGas: '0x1e8480' } });
      }
      if (body.method === 'eth_estimateUserOperationGas') {
        return reply({
          callGasLimit: '0x35b60',
          verificationGasLimit: '0x1fbd0',
          preVerificationGas: '0xfde8',
          paymasterVerificationGasLimit: '0x1fbd0',
          paymasterPostOpGasLimit: '0xea60',
        });
      }
      if (body.method === 'eth_sendUserOperation') {
        const op = body.params[0] as { callData: Hex };
        broadcasts.push({
          label: `A tx1 USDC Multicall via paymaster, ${USDC_UNITS} units, No take-back`,
          hash: confirmedHash,
          claimSigners: claimSignersIn(op.callData),
        });
        return reply(keccak256(stringToHex('f-client-202-A-userop')));
      }
      if (body.method === 'eth_getUserOperationReceipt') {
        return reply({ success: true, receipt: { transactionHash: confirmedHash } });
      }
      throw new Error(`Unhandled bundler method ${body.method}`);
    };

    const catcher = hookCatcher();
    const options = {
      signer: signerKey,
      items: [
        { amount: USDC_UNITS, asset: 'USDC', noTakeBack: true },
        { amount: ETH_WEI, asset: 'ETH' },
      ],
      chainTimestampSec: CHAIN_TS,
      publicClient,
      bundlerUrls: ['https://bundler-a.invalid/rpc'],
      bundlerFetch,
      ...catcher.hooks,
    } as unknown as ExecuteBatchPayoutOptions;

    let handed: unknown[] = [];
    let outcome = '';
    try {
      const res = await executeBatchPayoutSlips(options);
      handed = [res, catcher.args];
      outcome = 'resolved';
    } catch (err) {
      handed = [err, catcher.args];
      outcome = `threw ${(err as Error)?.name}: "${(err as Error)?.message}"`;
    }
    results.push(judge('A (record sequence: paymaster USDC, then ETH with no walletClient)', broadcasts, outcome, handed));
  }

  // ---------------- Scenario B: walletClient; second receipt wait times out after the send --------------------
  {
    const signerKey = generatePrivateKey();
    const account = privateKeyToAccount(signerKey);
    const broadcasts: Broadcast[] = [];
    let sends = 0;
    const walletClient = {
      account,
      chain: base,
      sendTransaction: async (tx: { to: Address; value?: bigint; data: Hex }) => {
        sends += 1;
        const hash = keccak256(stringToHex(`f-client-202-B-tx${sends}`));
        broadcasts.push({
          label: `B tx${sends} to ${tx.to}, value ${tx.value ?? 0n} wei`,
          hash,
          claimSigners: claimSignersIn(tx.data),
        });
        return hash;
      },
    };
    const publicClient = {
      readContract: async ({ functionName }: { functionName: string }) => {
        throw new Error(`Unexpected readContract: ${functionName}`);
      },
      getCode: async () => '0x',
      getBlock: async () => ({ timestamp: BigInt(CHAIN_TS) }),
      waitForTransactionReceipt: async ({ hash }: { hash: Hex }) => {
        if (broadcasts.length >= 2 && hash === broadcasts[1]!.hash) {
          throw new Error('Timed out while waiting for transaction receipt (mock RPC timeout)');
        }
        return { transactionHash: hash, blockNumber: 28_000_000n, status: 'success', logs: [] };
      },
    } as unknown as PublicClient;

    const catcher = hookCatcher();
    const options = {
      signer: signerKey,
      items: [
        { amount: USDC_UNITS, asset: 'USDC', noTakeBack: true },
        { amount: ETH_WEI, asset: 'ETH' },
      ],
      chainTimestampSec: CHAIN_TS,
      publicClient,
      walletClient,
      ...catcher.hooks,
    } as unknown as ExecuteBatchPayoutOptions;

    let handed: unknown[] = [];
    let outcome = '';
    try {
      const res = await executeBatchPayoutSlips(options);
      handed = [res, catcher.args];
      outcome = 'resolved';
    } catch (err) {
      handed = [err, catcher.args];
      outcome = `threw ${(err as Error)?.name}: "${(err as Error)?.message}"`;
    }
    results.push(judge('B (walletClient; receipt wait of tx2 rejects after the send)', broadcasts, outcome, handed));
  }

  // Positive control for the detector: a key carried on an error (as a corrected SDK might do) must be found.
  {
    const k = generatePrivateKey();
    const e = Object.assign(new Error('control'), { prepared: { slips: [{ claimPrivateKey: k }] } });
    const found = addressesWithReachableKey(reachableStrings([e]));
    expect(found.has(privateKeyToAccount(k).address.toLowerCase()), 'detector self-check failed').toBe(true);
  }

  // Sanity: the decoder must have found the claim signers of what was broadcast, or the check below means nothing.
  for (const r of results) {
    for (const b of r.broadcasts) {
      expect(b.claimSigners.length, `decoder found no claimSigner in broadcast "${b.label}"`).toBeGreaterThan(0);
    }
  }

  // Hashes are shortened in the output so no 64-hex run lands in the evidence log.
  const short = (h: Hex) => `${h.slice(0, 12)}...${h.slice(-6)}`;
  const report = results
    .map((r) => {
      const sent = r.broadcasts.length
        ? r.broadcasts
            .map((b) => `    - ${b.label}; hash ${short(b.hash)}; claimSigner(s) ${b.claimSigners.join(', ')}`)
            .join('\n')
        : '    - nothing reached the chain';
      return [
        `  Scenario ${r.name}`,
        `    broadcast before the call ended (${r.broadcasts.length}):`,
        sent,
        `    call outcome: ${r.outcome}`,
        `    broadcast hashes NOT handed back: ${
          r.missingHashes.length ? r.missingHashes.map(short).join(', ') : 'none'
        }`,
        `    minted slips whose claim key is NOT handed back: ${
          r.missingKeysFor.length ? r.missingKeysFor.join(', ') : 'none'
        }`,
      ].join('\n');
    })
    .join('\n');

  const lost = results.reduce((n, r) => n + r.missingKeysFor.length + r.missingHashes.length, 0);
  expect(
    lost,
    `expected every slip already sent to the chain to leave its claim key and hash with the caller, but ${lost} item(s) were dropped:\n${report}\n`,
  ).toBe(0);
});
