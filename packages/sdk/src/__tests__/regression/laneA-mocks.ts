// Shared mocks for the route tests of fix group 1, lane A (run sdk-mcp-2026-11-22): F-CLIENT-202, 215, 220
// and routes 15 and 16 of F-CLIENT-201. Not a test file: vitest only runs *.test.ts.
//
// Everything here is a mock. Nothing reaches the network (vitest.setup.ts refuses it anyway), and every key
// is generated at run time.

import { inspect } from 'node:util';
import {
  encodeAbiParameters,
  encodeEventTopics,
  keccak256,
  parseAbiParameters,
  stringToHex,
  type Address,
  type Chain,
  type Hex,
  type PublicClient,
} from 'viem';
import { privateKeyToAccount, type PrivateKeyAccount } from 'viem/accounts';
import { base } from 'viem/chains';
import { vi } from 'vitest';
import { CRYPTO_SLIP_VAULT_V32_ABI } from '../../abi.js';
import type { PreparedBatchPayout } from '../../batch.js';
import { SlipStatus, USDC_BASE_ADDRESS, vaultAddress, type VaultTag } from '../../constants.js';
import { RelayGatewayClient, type BundlerFetchFn } from '../../paymaster.js';

export const CHAIN_TS = 1_795_000_000;
export const MERCHANT: Address = '0x1111111111111111111111111111111111111199';

// ---------------------------------------------------------------------------------------------------------
// What the caller got back: every string reachable from a value (non-enumerable properties and causes too).
// ---------------------------------------------------------------------------------------------------------

export function reachableStrings(root: unknown): string[] {
  const out: string[] = [];
  const seen = new Set<unknown>();
  const walk = (v: unknown, depth: number): void => {
    if (depth > 16 || v === null || v === undefined) return;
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

/** Addresses whose private key is reachable (as a bounded 64-hex run) from `root`. */
export function reachableKeyAddresses(root: unknown): Set<string> {
  const found = new Set<string>();
  const re = /(?<![0-9a-fA-F])([0-9a-fA-F]{64})(?![0-9a-fA-F])/g;
  for (const s of reachableStrings(root)) {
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

/** Which of the usual ways of printing an error show one of `secrets` (keys with or without 0x, codes, salts). */
export function channelsThatPrint(err: unknown, secrets: readonly string[]): string[] {
  const needles = secrets
    .filter((s) => s.length > 0)
    .map((s) => s.toLowerCase().replace(/^0x/, ''));
  const channels: Record<string, () => string> = {
    'JSON.stringify': () => JSON.stringify(err),
    String: () => String(err),
    'util.inspect': () => inspect(err, { depth: 8 }),
    message: () => String((err as Error)?.message),
    stack: () => String((err as Error)?.stack),
    'Object.keys values': () =>
      JSON.stringify(
        Object.keys(err as object).map((k) => {
          const v = (err as Record<string, unknown>)[k];
          return typeof v === 'bigint' ? v.toString() : v;
        }),
        (_k, v: unknown) => (typeof v === 'bigint' ? v.toString() : v),
      ),
  };
  const hits: string[] = [];
  for (const [name, render] of Object.entries(channels)) {
    let text: string;
    try {
      text = render().toLowerCase();
    } catch (e) {
      hits.push(`${name} threw ${(e as Error).message}`);
      continue;
    }
    if (needles.some((n) => text.includes(n))) hits.push(name);
  }
  return hits;
}

export function hashOf(label: string): Hex {
  return keccak256(stringToHex(label));
}

// ---------------------------------------------------------------------------------------------------------
// Batch payout (executeBatchPayoutSlips): a scripted chain, wallet client and bundler.
// ---------------------------------------------------------------------------------------------------------

export type SendScript = 'ok' | 'throw-after-accept' | 'throw-before-accept';
export type ReceiptScript = 'ok' | 'reject' | 'reverted' | 'wrong-creator';
export type UserOpScript = 'ok' | 'pending' | 'answer-lost' | 'reverted';

export interface BatchHarnessOptions {
  /** What walletClient.sendTransaction does for send number n (0-based). */
  send?: (n: number) => SendScript;
  /** What waitForTransactionReceipt does for transaction index n (0-based). */
  receipt?: (n: number) => ReceiptScript;
  /** What the bundler does with UserOperation number n (0-based). */
  userOp?: (n: number) => UserOpScript;
  /** USDC balance the paymaster check reads; called with the number of transactions already sent. */
  usdcBalance?: (sent: number) => bigint;
  /** Code of the creator (for the Simple7702 self-batch). */
  creatorCode?: Hex;
  /** Account of the wallet client (defaults to the signer). */
  walletAccountKey?: Hex;
  withWalletClient?: boolean;
}

export interface BatchEvent {
  kind: 'hook' | 'send' | 'userop';
  detail: string;
}

/** The mock wallet clients of this file: enough of a viem WalletClient for the SDK's send paths. */
export interface MockWalletClient {
  account: PrivateKeyAccount;
  chain: Chain;
  sendTransaction: (tx: { to: Address; value?: bigint; data: Hex }) => Promise<Hex>;
}

export interface BatchHarness {
  publicClient: PublicClient;
  walletClient: MockWalletClient | undefined;
  bundlerFetch: BundlerFetchFn;
  events: BatchEvent[];
  /** Hashes of every transaction the mock node or bundler took, in order. */
  txHashes: Hex[];
  /** Wallet sends plus bundler eth_sendUserOperation calls. */
  sends: () => number;
  onBeforeBroadcast: (p: PreparedBatchPayout) => void;
  setPrepared: (p: PreparedBatchPayout) => void;
  restore: () => void;
}

export function makeBatchHarness(signerKey: Hex, opts: BatchHarnessOptions = {}): BatchHarness {
  const events: BatchEvent[] = [];
  const txHashes: Hex[] = [];
  let prepared: PreparedBatchPayout | null = null;
  let userOpCount = 0;
  let timeShift = 0;

  const hashForTx = (n: number): Hex => hashOf(`lane-a-batch-tx-${n}-${signerKey.slice(2, 10)}`);

  const receiptFor = (hash: Hex) => {
    const n = txHashes.indexOf(hash);
    if (n < 0) throw new Error('receipt for an unknown hash');
    const script = opts.receipt?.(n) ?? 'ok';
    if (script === 'reject') throw new Error('Timed out while waiting for transaction receipt (mock)');
    const p = prepared;
    const tx = p?.transactions[n];
    const logs =
      p && tx
        ? tx.slipIndices.map((idx) => {
            const s = p.slips[idx]!;
            return {
              address: p.vaultAddress,
              topics: encodeEventTopics({
                abi: CRYPTO_SLIP_VAULT_V32_ABI,
                eventName: 'SlipMinted',
                args: {
                  slipId: BigInt(7000 + idx),
                  creator:
                    script === 'wrong-creator'
                      ? privateKeyToAccount(hashOf('someone-else')).address
                      : p.creator,
                  asset: s.tokenAddress,
                },
              }) as Hex[],
              data: encodeAbiParameters(
                parseAbiParameters('uint256 amount, address claimSigner, uint48 expiresAt'),
                [s.grossAmountUnits, s.claimSigner, Number(s.cancelLockedUntil)],
              ),
            };
          })
        : [];
    return {
      transactionHash: hash,
      blockNumber: 28_000_000n,
      status: script === 'reverted' ? 'reverted' : 'success',
      logs,
    };
  };

  const publicClient = {
    readContract: async ({ functionName }: { functionName: string }) => {
      if (functionName === 'balanceOf') return opts.usdcBalance?.(txHashes.length) ?? 50_000_000n;
      if (functionName === 'nonces') return 0n;
      if (functionName === 'getNonce') return 0n;
      if (functionName === 'paused') return false;
      throw new Error(`Unexpected readContract: ${functionName}`);
    },
    getCode: async () => opts.creatorCode ?? '0x',
    getTransactionCount: async () => 0,
    getBalance: async () => 10n ** 18n,
    estimateFeesPerGas: async () => ({ maxFeePerGas: 10_000_000n, maxPriorityFeePerGas: 1_000_000n }),
    getBlock: async () => ({ timestamp: BigInt(CHAIN_TS) }),
    waitForTransactionReceipt: async ({ hash }: { hash: Hex }) => receiptFor(hash),
  } as unknown as PublicClient;

  const walletAccount = privateKeyToAccount(opts.walletAccountKey ?? signerKey);
  const walletClient: MockWalletClient | undefined =
    opts.withWalletClient === false
      ? undefined
      : {
          account: walletAccount,
          chain: base,
          sendTransaction: async (tx: { to: Address; value?: bigint; data: Hex }) => {
            const n = events.filter((e) => e.kind === 'send').length;
            events.push({ kind: 'send', detail: `to ${tx.to}` });
            const script = opts.send?.(n) ?? 'ok';
            if (script === 'throw-before-accept') {
              throw new Error('gas estimation failed (mock, nothing accepted)');
            }
            const hash = hashForTx(txHashes.length);
            txHashes.push(hash);
            if (script === 'throw-after-accept') {
              throw new Error('HTTP request timed out after the node accepted the raw transaction (mock)');
            }
            return hash;
          },
        };

  const reply = (result: unknown) => new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result }));
  const bundlerFetch: BundlerFetchFn = async (_url, init) => {
    const body = JSON.parse(String(init.body)) as { method: string; params: unknown[] };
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
      const n = userOpCount++;
      events.push({ kind: 'userop', detail: `userop ${n}` });
      const hash = hashForTx(txHashes.length);
      txHashes.push(hash);
      const script = opts.userOp?.(n) ?? 'ok';
      if (script === 'answer-lost') throw new Error('The operation was aborted due to timeout (mock)');
      return reply(hashOf(`lane-a-userop-${n}`));
    }
    if (body.method === 'eth_getUserOperationReceipt') {
      const n = userOpCount - 1;
      const script = opts.userOp?.(n) ?? 'ok';
      if (script === 'pending') {
        // The bundler holds the operation; move the clock past the 25 s poll window.
        timeShift += 30_000;
        return reply(null);
      }
      return reply({
        success: script !== 'reverted',
        receipt: { transactionHash: txHashes[txHashes.length - 1] },
      });
    }
    throw new Error(`Unhandled bundler method ${body.method}`);
  };

  const realNow = Date.now.bind(Date);
  const nowSpy = vi.spyOn(Date, 'now').mockImplementation(() => realNow() + timeShift);

  return {
    publicClient,
    walletClient,
    bundlerFetch,
    events,
    txHashes,
    sends: () => events.filter((e) => e.kind === 'send' || e.kind === 'userop').length,
    onBeforeBroadcast: (p: PreparedBatchPayout) => {
      prepared = p;
      events.push({ kind: 'hook', detail: `${p.slips.length} slips` });
    },
    /** Lets a test that passes no hook still give the receipts their logs. */
    setPrepared: (p: PreparedBatchPayout) => {
      prepared = p;
    },
    restore: () => nowSpy.mockRestore(),
  };
}

// ---------------------------------------------------------------------------------------------------------
// Slip operations (keepSlip, splitAndPay, combineSlips): a scripted chain, relay, bundler and wallet.
// ---------------------------------------------------------------------------------------------------------

export interface ChainSlip {
  amount: bigint;
  asset?: Address;
  creator: Address;
  claimSigner: Address;
  cancelLockedUntil?: bigint;
  nonce?: bigint;
  refundBeneficiary?: Address;
}

export function opsPublicClient(params: {
  vault: VaultTag;
  slips: Map<bigint, ChainSlip>;
  /** A number, or a function read at each balance check (to change the balance between batches). */
  usdcBalance?: bigint | (() => bigint);
  ethBalance?: bigint | (() => bigint);
  receipt?: (hash: Hex) => unknown;
}): PublicClient {
  const vAddr = vaultAddress(params.vault).toLowerCase();
  return {
    getBlock: async () => ({ timestamp: BigInt(CHAIN_TS) }),
    getBalance: async () => {
      const b = params.ethBalance;
      return typeof b === 'function' ? b() : (b ?? 0n);
    },
    getCode: async () => '0x',
    getTransactionCount: async () => 0,
    estimateFeesPerGas: async () => ({ maxFeePerGas: 10_000_000n, maxPriorityFeePerGas: 1_000_000n }),
    waitForTransactionReceipt: async ({ hash }: { hash: Hex }) => {
      if (params.receipt) return params.receipt(hash);
      return { transactionHash: hash, blockNumber: 28_000_000n, status: 'success', logs: [] };
    },
    readContract: async ({
      address,
      functionName,
      args,
    }: {
      address: Address;
      functionName: string;
      args?: readonly unknown[];
    }) => {
      if (address.toLowerCase() !== vAddr) {
        if (functionName === 'balanceOf') {
          const b = params.usdcBalance;
          return typeof b === 'function' ? b() : (b ?? 0n);
        }
        if (functionName === 'nonces' || functionName === 'getNonce') return 0n;
        if (functionName === 'paused') return false;
        throw new Error(`Unexpected readContract ${functionName} at ${address}`);
      }
      const id = BigInt((args?.[0] as bigint) ?? 0n);
      const s = params.slips.get(id);
      if (!s) throw new Error(`Unexpected slip id ${id}`);
      if (functionName === 'slips') {
        return [
          s.asset ?? USDC_BASE_ADDRESS,
          s.amount,
          CHAIN_TS - 100_000,
          s.cancelLockedUntil ?? 0n,
          s.creator,
          s.claimSigner,
          SlipStatus.ACTIVE,
        ] as const;
      }
      if (functionName === 'nonces') return s.nonce ?? 0n;
      if (functionName === 'refundBeneficiary') return s.refundBeneficiary ?? s.creator;
      if (functionName === 'refundFeeRequired') return false;
      throw new Error(`Unexpected readContract: ${functionName}`);
    },
  } as unknown as PublicClient;
}

export interface RelayHit {
  path: string;
  host: string;
  newSigner: Address | null;
}

export type RelayAnswer =
  | { status: number; body: Record<string, unknown> }
  /** A page that is not JSON, as a proxy or host sends it (for example an HTML 502 page). */
  | { status: number; text: string; contentType: string }
  | { network: 'abort' | 'reset' };

/** A real RelayGatewayClient whose fetch answers by script: `answer(n)` for request number n (0-based). */
export function scriptedRelay(
  answer: (n: number, body: Record<string, unknown>) => RelayAnswer,
  opts: { gateways?: string[]; partnerKey?: string } = {},
) {
  const hits: RelayHit[] = [];
  const fetchFn = (async (url: string, init: { body?: unknown }) => {
    const body = JSON.parse(String(init.body)) as Record<string, unknown>;
    const signer = (body.newClaimSigner ?? body.newChangeSigner ?? null) as string | null;
    const u = new URL(url);
    const n = hits.length;
    hits.push({ path: u.pathname, host: u.host, newSigner: signer ? (signer as Address) : null });
    const a = answer(n, body);
    if ('network' in a) {
      if (a.network === 'abort') {
        const e = new Error('This operation was aborted');
        e.name = 'AbortError';
        throw e;
      }
      throw new TypeError('fetch failed: socket hang up');
    }
    if ('text' in a) {
      return new Response(a.text, { status: a.status, headers: { 'content-type': a.contentType } });
    }
    return new Response(JSON.stringify(a.body), {
      status: a.status,
      headers: { 'content-type': 'application/json' },
    });
  }) as unknown as typeof fetch;
  const client = new RelayGatewayClient({
    gatewayUrls: opts.gateways ?? ['https://relay-a.invalid'],
    ...(opts.partnerKey ? { partnerKey: opts.partnerKey } : {}),
    fetchFn,
  });
  return { client, hits };
}

/** A bundler for the paymaster tier of executeGaslessTransport. */
export function scriptedBundler(scriptFor: UserOpScript | ((n: number) => UserOpScript)): {
  bundlerFetch: BundlerFetchFn;
  sent: () => number;
  /** The transaction hash the bundler reports for UserOperation number n (0-based). */
  txHashOf: (n: number) => Hex;
  restore: () => void;
} {
  let sent = 0;
  let timeShift = 0;
  // The script of the UserOperation sent last (number sent - 1).
  const current = (): UserOpScript =>
    typeof scriptFor === 'function' ? scriptFor(Math.max(0, sent - 1)) : scriptFor;
  const txHashOf = (n: number): Hex => hashOf(`lane-a-ops-uo-tx-${n}`);
  const reply = (result: unknown) => new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result }));
  const bundlerFetch: BundlerFetchFn = async (_url, init) => {
    const body = JSON.parse(String(init.body)) as { method: string };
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
      sent += 1;
      if (current() === 'answer-lost') throw new Error('The operation was aborted due to timeout (mock)');
      return reply(hashOf(`lane-a-ops-userop-${sent}`));
    }
    if (body.method === 'eth_getUserOperationReceipt') {
      const script = current();
      if (script === 'pending') {
        timeShift += 30_000;
        return reply(null);
      }
      return reply({ success: script !== 'reverted', receipt: { transactionHash: txHashOf(sent - 1) } });
    }
    throw new Error(`Unhandled bundler method ${body.method}`);
  };
  const realNow = Date.now.bind(Date);
  const nowSpy = vi.spyOn(Date, 'now').mockImplementation(() => realNow() + timeShift);
  return { bundlerFetch, sent: () => sent, txHashOf, restore: () => nowSpy.mockRestore() };
}

/** A wallet client whose sendTransaction records the call and then throws, as after an ambiguous send. */
export function throwingWalletClient(key: Hex, sends: string[]): MockWalletClient {
  return {
    account: privateKeyToAccount(key),
    chain: base,
    sendTransaction: async (tx: { to: Address; data: Hex }) => {
      sends.push(tx.to);
      throw new Error('HTTP request timed out after the node accepted the raw transaction (mock)');
    },
  };
}

// ---------------------------------------------------------------------------------------------------------
// Property tests (fix group 1, lane P): a seeded generator, a runner that names the failing case, and a way to
// skip the paymaster's poll wait. Added by lane P; nothing above this line was changed.
// ---------------------------------------------------------------------------------------------------------

/** mulberry32: a small seeded generator. The same seed gives the same numbers on every run and machine. */
export function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export interface Rng {
  /** A number in [0, 1). */
  next: () => number;
  /** An integer in [lo, hi], both included. */
  int: (lo: number, hi: number) => number;
  pick: <T>(xs: readonly T[]) => T;
  chance: (p: number) => boolean;
}

export function makeRng(seed: number): Rng {
  const next = mulberry32(seed);
  const int = (lo: number, hi: number) => lo + Math.floor(next() * (hi - lo + 1));
  return {
    next,
    int,
    pick: <T>(xs: readonly T[]): T => xs[int(0, xs.length - 1)]!,
    chance: (p: number) => next() < p,
  };
}

/** The seed of one case: each case can be replayed on its own, whatever ran before it. */
export function caseSeedOf(seed: number, index: number): number {
  return (seed ^ Math.imul(index + 1, 0x9e3779b1)) >>> 0;
}

export interface PropertyReport<C> {
  ran: number;
  cases: C[];
  failures: string[];
}

/**
 * Runs `cases` generated cases one after the other. A failing case does not stop the run; the report names the
 * seed, the case number, the case seed and the case itself (described without keys), so it can be replayed:
 * set SDK_PROPERTY_CASE=<number> to run that one case only (the property tests then fail at the end on purpose,
 * so a replay can never pass for the whole suite).
 */
export async function runProperty<C>(params: {
  name: string;
  seed: number;
  cases: number;
  generate: (rng: Rng, index: number) => C;
  /** Must not contain a key, a claim code or a salt: it is printed on a failure. */
  describe: (c: C) => string;
  run: (c: C, index: number) => Promise<void>;
}): Promise<PropertyReport<C>> {
  const only = process.env.SDK_PROPERTY_CASE;
  const indexes =
    only !== undefined && only !== ''
      ? [Number(only)]
      : Array.from({ length: params.cases }, (_x, i) => i);
  const report: PropertyReport<C> = { ran: 0, cases: [], failures: [] };
  for (const index of indexes) {
    const cs = caseSeedOf(params.seed, index);
    const c = params.generate(makeRng(cs), index);
    report.cases.push(c);
    report.ran += 1;
    try {
      await params.run(c, index);
    } catch (err) {
      const why = err instanceof Error ? err.message : String(err);
      report.failures.push(
        `${params.name}: seed 0x${params.seed.toString(16)}, case #${index} (case seed 0x${cs.toString(16)}): ${params.describe(c)}\n` +
          `  ${why}\n  replay: SDK_PROPERTY_CASE=${index} npx vitest run <this file>`,
      );
    }
  }
  return report;
}

/** Throws a plain Error with `message` when `cond` is false. Messages must not contain a key. */
export function must(cond: unknown, message: string): asserts cond {
  if (!cond) throw new Error(message);
}

/**
 * The paymaster polls for a receipt every 1.5 s of real time. In a property test with many "still pending"
 * cases that wait alone would pass 30 s, so this turns exactly that wait into 0 ms. The poll deadline is moved
 * by the mocked Date.now of the bundler mocks, so the SDK still sees the window close and throws the same
 * PaymasterPendingError. Every other timer keeps its delay.
 */
export function skipPaymasterPollWait(pollIntervalMs = 1_500): () => void {
  const realSetTimeout = globalThis.setTimeout;
  const spy = vi
    .spyOn(globalThis, 'setTimeout')
    .mockImplementation(((fn: (...a: unknown[]) => void, ms?: number, ...rest: unknown[]) =>
      realSetTimeout(fn, ms === pollIntervalMs ? 0 : ms, ...rest)) as unknown as typeof setTimeout);
  return () => spy.mockRestore();
}

/** "kind: count" lines, and the kinds of `expected` that no case generated. */
export function tally(values: readonly string[], expected: readonly string[]): { table: string; missing: string[] } {
  const counts = new Map<string, number>(expected.map((k) => [k, 0]));
  for (const v of values) counts.set(v, (counts.get(v) ?? 0) + 1);
  const table = [...counts.entries()].map(([k, n]) => `  ${k}: ${n}`).join('\n');
  return { table, missing: expected.filter((k) => (counts.get(k) ?? 0) === 0) };
}
