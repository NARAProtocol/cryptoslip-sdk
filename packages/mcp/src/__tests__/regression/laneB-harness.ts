// Shared mocks for the route tests of fix group 1, lane B (run sdk-mcp-2026-11-22): the payout journal of the MCP
// tools (F-CLIENT-202, F-CLIENT-222, and the MCP half of F-CLIENT-201 route 14, F-CLIENT-215 route 23 and
// F-CLIENT-220 route 30). Not a test file: vitest only runs *.test.ts.
//
// A small model of Base for payouts. The real executeBatchPayoutSlips of the SDK runs against it: the mock node and
// the mock bundler mint a slip only when a transaction that carries its signed permit reaches them, and a receipt
// carries the SlipMinted logs of what that transaction minted. Nothing reaches the network (vitest.setup.ts refuses
// it anyway), and every key is generated at run time.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import {
  decodeFunctionData,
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
import { generatePrivateKey, privateKeyToAccount, type PrivateKeyAccount } from 'viem/accounts';
import { base } from 'viem/chains';
import { vi } from 'vitest';
import {
  CRYPTO_SLIP_VAULT_V32_ABI,
  NARA_BASE_ADDRESS,
  USDC_BASE_ADDRESS,
  ZERO_ADDRESS,
  encodeSlipUrl,
  executeBatchPayoutSlips,
  parseSlipUrl,
  vaultAddress,
  type BundlerFetchFn,
  type PreparedBatchPayout,
  type PreparedBatchTransaction,
  type UserOpCall,
} from '@cryptoslip/sdk';
import { PocketSlipVault, type PocketSlipVaultConfig } from '../../pocketSlip.js';
import { createCryptoSlipMcpServer } from '../../server.js';

export interface ChainRow {
  slipId: bigint;
  vault: Address;
  asset: Address;
  amount: bigint;
  createdAt: number;
  cancelLockedUntil: bigint;
  creator: Address;
  claimSigner: Address;
  refundBeneficiary: Address;
  refundFeeRequired: boolean;
  nonce: bigint;
  status: number;
  /** True for a slip minted by a payout in this test (not one the test put there first). */
  fromPayout: boolean;
}

export type SendScript = 'ok' | 'throw-before-accept' | 'throw-after-accept' | 'frontrun';
export type ReceiptScript = 'ok' | 'reject' | 'drop-first-log';
export type UserOpScript = 'ok' | 'pending';
export type ChainPoint =
  | 'prepare'
  | 'after-hook'
  | 'before-accept'
  | 'after-accept'
  | 'receipt'
  | 'after-receipt'
  | 'direct';

export interface PayoutChainOptions {
  /** What the wallet client does with mint send number n (0-based). */
  send?: (n: number) => SendScript;
  /** What the receipt wait does for mint transaction number n (0-based). */
  receipt?: (n: number) => ReceiptScript;
  /** What the bundler does with UserOperation number n (0-based). */
  userOp?: (n: number) => UserOpScript;
  /** Called at named points of every payout: a test may wait there, take a snapshot, or throw. */
  at?: (point: ChainPoint) => void | Promise<void>;
  /** Slips that exist before the test (a pocket slip, for example). */
  initialSlips?: Array<Omit<ChainRow, 'fromPayout' | 'vault'> & { vault?: Address }>;
}

interface LearnedTx {
  tx: PreparedBatchTransaction;
  prepared: PreparedBatchPayout;
  hash?: Hex;
  mintedIds: bigint[];
  sent: boolean;
}

/** A mock wallet client for one account (the direct path). */
export type MockWallet = {
  account: PrivateKeyAccount;
  chain: Chain;
  signTypedData: (args: Parameters<PrivateKeyAccount['signTypedData']>[0] & { account?: unknown }) => Promise<Hex>;
  signMessage: (args: { message: string }) => Promise<Hex>;
  sendTransaction: (tx: { to: Address; value?: bigint; data: Hex }) => Promise<Hex>;
};

/** What createPayoutChain gives a test. Written out, so the type check does not have to name viem's inner types. */
export interface PayoutChain {
  slips: Map<string, ChainRow>;
  publicClient: PublicClient;
  bundlerFetch: BundlerFetchFn;
  directBroadcast: (call: UserOpCall) => Promise<Hex>;
  broadcastedCalls: UserOpCall[];
  executor: NonNullable<PocketSlipVaultConfig['customBatchExecutor']>;
  events: string[];
  naraNonceReads: bigint[];
  makeWallet: (account: PrivateKeyAccount) => MockWallet;
  /** Slips minted by payouts in this test. */
  payoutSlips: () => ChainRow[];
  executorCalls: () => number;
  mintSends: () => number;
  advance: (ms: number) => void;
  restore: () => void;
}

/** A model of Base, its wallet client and its bundler, enough for the payout paths of the MCP tools. */
export function createPayoutChain(opts: PayoutChainOptions = {}): PayoutChain {
  const slips = new Map<string, ChainRow>();
  let nextSlipId = 1000n;
  for (const s of opts.initialSlips ?? []) {
    slips.set(s.slipId.toString(), { vault: vaultAddress('v33'), ...s, fromPayout: false });
    if (s.slipId >= nextSlipId) nextSlipId = s.slipId + 1n;
  }
  const naraNonces = new Map<string, bigint>();
  /** Every read of NARA.nonces(creator), with the value it returned. */
  const naraNonceReads: bigint[] = [];
  const learned: LearnedTx[] = [];
  const revertedHashes = new Set<Hex>();
  const droppedLogHashes = new Set<Hex>();
  const broadcastedCalls: UserOpCall[] = [];
  const events: string[] = [];
  let mintSends = 0;
  let userOps = 0;
  let executorCalls = 0;
  let txCounter = 0;
  let timeShiftMs = 0;

  const realNow = Date.now.bind(Date);
  const nowSpy = vi.spyOn(Date, 'now').mockImplementation(() => realNow() + timeShiftMs);
  const nowSec = (): number => Math.floor(Date.now() / 1000);
  const at = async (point: ChainPoint): Promise<void> => {
    events.push(point);
    await opts.at?.(point);
  };
  const newHash = (label: string): Hex => keccak256(stringToHex(`lane-b-${label}-${txCounter++}-${realNow()}`));

  const mint = (entry: LearnedTx): void => {
    for (const idx of entry.tx.slipIndices) {
      const s = entry.prepared.slips[idx]!;
      const id = nextSlipId++;
      slips.set(id.toString(), {
        slipId: id,
        vault: entry.prepared.vaultAddress,
        asset: s.asset === 'ETH' ? ZERO_ADDRESS : s.tokenAddress,
        amount: s.grossAmountUnits,
        createdAt: nowSec(),
        cancelLockedUntil: s.cancelLockedUntil,
        creator: entry.prepared.creator,
        claimSigner: s.claimSigner,
        refundBeneficiary: entry.prepared.creator,
        refundFeeRequired: false,
        nonce: 0n,
        status: 1,
        fromPayout: true,
      });
      entry.mintedIds.push(id);
      if (s.asset === 'NARA') {
        const k = entry.prepared.creator.toLowerCase();
        naraNonces.set(k, (naraNonces.get(k) ?? 0n) + 1n);
      }
    }
  };

  const receiptFor = (hash: Hex) => {
    const entry = learned.find((l) => l.hash === hash);
    if (!entry) {
      return { transactionHash: hash, blockNumber: 28_600_000n, status: 'success', logs: [] as unknown[] };
    }
    let logs = entry.mintedIds.map((id, i) => {
      const s = entry.prepared.slips[entry.tx.slipIndices[i]!]!;
      return {
        address: entry.prepared.vaultAddress,
        topics: encodeEventTopics({
          abi: CRYPTO_SLIP_VAULT_V32_ABI,
          eventName: 'SlipMinted',
          args: { slipId: id, creator: entry.prepared.creator, asset: s.asset === 'ETH' ? ZERO_ADDRESS : s.tokenAddress },
        }) as Hex[],
        data: encodeAbiParameters(parseAbiParameters('uint256 amount, address claimSigner, uint48 expiresAt'), [
          s.grossAmountUnits,
          s.claimSigner,
          Number(s.cancelLockedUntil),
        ]),
      };
    });
    if (droppedLogHashes.has(hash)) logs = logs.slice(1);
    return {
      transactionHash: hash,
      blockNumber: 28_600_000n,
      status: revertedHashes.has(hash) ? 'reverted' : 'success',
      logs,
    };
  };

  // A transaction of a payout reached the node (or the bundler): its slips now exist.
  const accept = (entry: LearnedTx, hash: Hex, script: SendScript | 'ok'): void => {
    entry.sent = true;
    entry.hash = hash;
    mint(entry);
    // A third party landed the same open permits first: the slips exist, and our own transaction reverts.
    if (script === 'frontrun') revertedHashes.add(hash);
  };

  const publicClient = {
    getBlock: async () => {
      await at('prepare');
      return { timestamp: BigInt(nowSec()), number: 28_600_000n };
    },
    getCode: async () => '0x',
    getBalance: async () => 10n ** 18n,
    getTransactionCount: async () => 0,
    estimateFeesPerGas: async () => ({ maxFeePerGas: 10_000_000n, maxPriorityFeePerGas: 1_000_000n }),
    readContract: async (args: { address: Address; functionName: string; args?: readonly unknown[] }) => {
      const addr = args.address.toLowerCase();
      const isVault = addr === vaultAddress('v33').toLowerCase() || addr === vaultAddress('v32').toLowerCase();
      if (isVault) {
        const row = slips.get(String(args.args?.[0] ?? ''));
        const sameVault = row && row.vault.toLowerCase() === addr ? row : undefined;
        switch (args.functionName) {
          case 'slips':
            if (!sameVault) return [ZERO_ADDRESS, 0n, 0, 0, ZERO_ADDRESS, ZERO_ADDRESS, 0] as const;
            return [
              sameVault.asset,
              sameVault.amount,
              sameVault.createdAt,
              Number(sameVault.cancelLockedUntil),
              sameVault.creator,
              sameVault.claimSigner,
              sameVault.status,
            ] as const;
          case 'nonces':
            return sameVault ? sameVault.nonce : 0n;
          case 'refundBeneficiary':
            return sameVault ? sameVault.refundBeneficiary : ZERO_ADDRESS;
          case 'refundFeeRequired':
            return sameVault ? sameVault.refundFeeRequired : false;
          case 'totalSlips': {
            let max = 0n;
            for (const r of slips.values()) if (r.vault.toLowerCase() === addr && r.slipId > max) max = r.slipId;
            return max;
          }
          case 'referralCredits':
            return 0n;
          default:
            throw new Error(`Unhandled vault readContract: ${args.functionName}`);
        }
      }
      if (addr === NARA_BASE_ADDRESS.toLowerCase() && args.functionName === 'nonces') {
        const value = naraNonces.get(String(args.args?.[0]).toLowerCase()) ?? 0n;
        naraNonceReads.push(value);
        return value;
      }
      if (args.functionName === 'balanceOf') return 1_000_000_000_000n;
      if (args.functionName === 'nonces' || args.functionName === 'getNonce') return 0n;
      if (args.functionName === 'paused') return false;
      // The Multicall3 view of scanReclaimableSlips: refused, so it reads slip by slip.
      throw new Error(`Unhandled readContract: ${args.functionName}`);
    },
    waitForTransactionReceipt: async ({ hash }: { hash: Hex }) => {
      const n = learned.findIndex((l) => l.hash === hash);
      await at('receipt');
      const script = n >= 0 ? (opts.receipt?.(n) ?? 'ok') : 'ok';
      if (script === 'reject') throw new Error('Timed out while waiting for transaction receipt (mock)');
      if (script === 'drop-first-log') droppedLogHashes.add(hash);
      const receipt = receiptFor(hash);
      await at('after-receipt');
      return receipt;
    },
  } as unknown as PublicClient;

  const makeWallet = (account: PrivateKeyAccount): MockWallet => ({
    account,
    chain: base as Chain,
    signTypedData: (args: Parameters<PrivateKeyAccount['signTypedData']>[0] & { account?: unknown }) => {
      const { account: _ignored, ...rest } = args;
      return account.signTypedData(rest as Parameters<PrivateKeyAccount['signTypedData']>[0]);
    },
    signMessage: ({ message }: { message: string }) => account.signMessage({ message }),
    sendTransaction: async (tx: { to: Address; value?: bigint; data: Hex }) => {
      // A refund by the creator (cryptoslip_reclaim_unclaimed with a wallet client).
      try {
        const decoded = decodeFunctionData({ abi: CRYPTO_SLIP_VAULT_V32_ABI, data: tx.data });
        if (decoded.functionName === 'refundSlip') {
          const row = slips.get(String(decoded.args[0]));
          if (!row || row.status !== 1) throw new Error('InvalidSlipStatus');
          row.status = 3;
          return newHash('refund');
        }
      } catch (err) {
        if ((err as Error).message === 'InvalidSlipStatus') throw err;
      }
      const entry = learned.find((l) => !l.sent && l.tx.data === tx.data);
      if (!entry) throw new Error('mock node: a transaction that is not a payout of this test');
      const n = mintSends++;
      await at('before-accept');
      const script = opts.send?.(n) ?? 'ok';
      if (script === 'throw-before-accept') throw new Error('gas estimation failed (mock, nothing accepted)');
      const hash = newHash('mint');
      accept(entry, hash, script);
      await at('after-accept');
      if (script === 'throw-after-accept') {
        throw new Error('HTTP request timed out after the node accepted the raw transaction (mock)');
      }
      return hash;
    },
  });

  const reply = (result: unknown) => new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result }));
  const bundlerFetch: BundlerFetchFn = async (_url, init) => {
    const body = JSON.parse(String(init.body)) as { method: string; params: unknown[] };
    const opCallData = (body.params?.[0] as { callData?: Hex } | undefined)?.callData;
    if (
      typeof opCallData === 'string' &&
      !learned.some((l) => !l.sent && opCallData.toLowerCase().includes(l.tx.data.slice(2).toLowerCase()))
    ) {
      // Not a payout of this test (the pocket's own split, say): refused before anything is sent, like an
      // unreachable bundler, so that move takes its next transport.
      return new Response('mock bundler: not a payout of this test', { status: 503 });
    }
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
      const n = userOps++;
      const entry = learned.find((l) => !l.sent && op.callData.toLowerCase().includes(l.tx.data.slice(2).toLowerCase()));
      if (!entry) throw new Error('mock bundler: an operation that is not a payout of this test');
      await at('before-accept');
      accept(entry, newHash('userop-tx'), 'ok');
      await at('after-accept');
      return reply(keccak256(stringToHex(`lane-b-userop-${n}`)));
    }
    if (body.method === 'eth_getUserOperationReceipt') {
      const n = userOps - 1;
      if ((opts.userOp?.(n) ?? 'ok') === 'pending') {
        // The bundler holds the operation past the 25 s poll window (it lands later, as the model says).
        timeShiftMs += 30_000;
        return reply(null);
      }
      const entry = learned.filter((l) => l.sent).at(-1);
      return reply({ success: true, receipt: { transactionHash: entry?.hash } });
    }
    throw new Error(`Unhandled bundler method ${body.method}`);
  };

  // The pocket's own moves (boot keep and the funding split of pay_human) go through directBroadcast.
  const directBroadcast = async (call: UserOpCall): Promise<Hex> => {
    await at('direct');
    broadcastedCalls.push(call);
    const hash = newHash('direct');
    directHashes.add(hash);
    const decoded = decodeFunctionData({ abi: CRYPTO_SLIP_VAULT_V32_ABI, data: call.data });
    if (decoded.functionName === 'acceptWithPermit') {
      const [slipId, , newClaimSigner, keepEscrowedInVault] = decoded.args;
      const row = slips.get(slipId.toString());
      if (!row || row.status !== 1 || row.nonce !== 0n) throw new Error('InvalidSlipStatus');
      row.claimSigner = newClaimSigner;
      row.nonce += 1n;
      if (keepEscrowedInVault) row.refundFeeRequired = true;
      return hash;
    }
    if (decoded.functionName === 'splitAndPayWithPermit') {
      const [slipId, paymentAmount, merchant, changeReceiver, newChangeSigner] = decoded.args;
      const row = slips.get(slipId.toString());
      if (!row || row.status !== 1) throw new Error('InvalidSlipStatus');
      row.status = 4;
      row.nonce += 1n;
      const changeAmount = row.amount - paymentAmount;
      let changeSlipId = 0n;
      if (changeAmount > 0n && changeReceiver.toLowerCase() === row.vault.toLowerCase()) {
        changeSlipId = nextSlipId++;
        slips.set(changeSlipId.toString(), {
          ...row,
          slipId: changeSlipId,
          amount: changeAmount,
          claimSigner: newChangeSigner,
          refundBeneficiary: newChangeSigner,
          refundFeeRequired: true,
          nonce: 0n,
          status: 1,
        });
      }
      directReceipts.set(hash, {
        logs: [
          {
            address: row.vault,
            topics: encodeEventTopics({
              abi: CRYPTO_SLIP_VAULT_V32_ABI,
              eventName: 'SlipSplitAndPaid',
              args: { originalSlipId: slipId, changeSlipId, merchant },
            }) as Hex[],
            data: encodeAbiParameters(parseAbiParameters('uint256, uint256'), [paymentAmount, changeAmount]),
          },
        ],
      });
      return hash;
    }
    return hash;
  };
  const directReceipts = new Map<Hex, { logs: unknown[] }>();
  const directHashes = new Set<Hex>();
  const realWait = publicClient.waitForTransactionReceipt.bind(publicClient);
  (publicClient as unknown as { waitForTransactionReceipt: unknown }).waitForTransactionReceipt = async (args: {
    hash: Hex;
  }) => {
    if (directHashes.has(args.hash)) {
      const logs = directReceipts.get(args.hash)?.logs ?? [];
      return { transactionHash: args.hash, blockNumber: 28_600_000n, status: 'success', logs };
    }
    return realWait(args as Parameters<typeof realWait>[0]);
  };

  /** The real SDK executor. The mock chain learns each prepared transaction only after the MCP's hook returned. */
  const executor = (async (options: Parameters<typeof executeBatchPayoutSlips>[0]) => {
    executorCalls += 1;
    return executeBatchPayoutSlips({
      ...options,
      onBeforeBroadcast: async (prepared: PreparedBatchPayout) => {
        await options.onBeforeBroadcast?.(prepared);
        for (const tx of prepared.transactions) learned.push({ tx, prepared, mintedIds: [], sent: false });
        await at('after-hook');
      },
    });
  }) as unknown as NonNullable<PocketSlipVaultConfig['customBatchExecutor']>;

  return {
    slips,
    publicClient,
    bundlerFetch,
    directBroadcast,
    broadcastedCalls,
    executor,
    events,
    naraNonceReads,
    makeWallet,
    /** Slips minted by payouts in this test. */
    payoutSlips: (): ChainRow[] => [...slips.values()].filter((r) => r.fromPayout),
    executorCalls: (): number => executorCalls,
    mintSends: (): number => mintSends + userOps,
    advance: (ms: number): void => {
      timeShiftMs += ms;
    },
    restore: (): void => nowSpy.mockRestore(),
  };
}

/**
 * A node that lies or lags (lane B2, plan 3.1 B item 7): from now on it answers "no such slip" for the given slip ids,
 * though they exist on the mock chain. Returns the function that makes it tell the truth again.
 */
export function hideSlipsFromReads(chain: PayoutChain, slipIds: readonly bigint[]): () => void {
  const hidden = new Set(slipIds.map((id) => id.toString()));
  const client = chain.publicClient as unknown as { readContract: (args: { functionName: string; args?: readonly unknown[] }) => Promise<unknown> };
  const real = client.readContract;
  client.readContract = async (args) => {
    if (args.functionName === 'slips' && hidden.has(String(args.args?.[0] ?? ''))) {
      return [ZERO_ADDRESS, 0n, 0, 0, ZERO_ADDRESS, ZERO_ADDRESS, 0] as const;
    }
    return real(args);
  };
  return () => {
    client.readContract = real;
  };
}

export const HIGH_CAPS = {
  maxPerCallUsdMicro: 500_000_000n,
  maxDailyUsdMicro: 5_000_000_000n,
  maxSpendsPerMinute: 100,
  allowOutboundSlipLinks: true,
} as const;

const tempDirs: string[] = [];
export function tempStatePath(prefix = 'lane-b-'): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return path.join(dir, 'pocket-state.json');
}
export function removeTempDirs(): void {
  for (const dir of tempDirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
}

/**
 * A vault that pays from a wallet client (the direct path) unless `paymaster` is set, in which case it pays through
 * the mock bundler with its own operator key (the default of the published command-line server).
 */
export function payoutVault(
  chain: PayoutChain,
  extra: PocketSlipVaultConfig & { paymaster?: boolean; walletKey?: Hex } = {},
): { vault: PocketSlipVault; walletKey: Hex } {
  const { paymaster, walletKey: givenKey, ...config } = extra;
  const walletKey = givenKey ?? generatePrivateKey();
  const vault = new PocketSlipVault({
    slipUrl: '',
    publicClient: chain.publicClient,
    isContainer: false,
    policy: { ...HIGH_CAPS },
    customBatchExecutor: chain.executor,
    transportOverrides: {
      directBroadcast: chain.directBroadcast,
      bundlerFetch: chain.bundlerFetch,
      bundlerUrls: ['https://bundler.invalid/rpc'],
    },
    ...(paymaster ? {} : { walletClient: chain.makeWallet(privateKeyToAccount(walletKey)) as never }),
    ...config,
  });
  return { vault, walletKey };
}

export async function connect(vault: PocketSlipVault): Promise<{ client: Client; close: () => Promise<void> }> {
  const { server } = createCryptoSlipMcpServer({ vault });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: 'lane-b-client', version: '1.0.0' });
  await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
  return {
    client,
    close: async () => {
      await client.close().catch(() => undefined);
      await server.close().catch(() => undefined);
    },
  };
}

export function toolBody(res: unknown): Record<string, unknown> {
  const content = (res as { content?: Array<{ text?: string }> }).content ?? [];
  return JSON.parse(content[0]?.text ?? '{}') as Record<string, unknown>;
}

export function readState(statePath: string): string {
  try {
    return fs.readFileSync(statePath, 'utf8');
  } catch {
    return '';
  }
}

/** Addresses whose private key is in `text` as a bounded 64-hex run, or inside a slip link found in `text`. */
export function keyAddressesIn(text: string): Set<string> {
  const found = new Set<string>();
  for (const m of text.matchAll(/(?<![0-9a-fA-F])([0-9a-fA-F]{64})(?![0-9a-fA-F])/g)) {
    try {
      found.add(privateKeyToAccount(`0x${m[1]!}` as Hex).address.toLowerCase());
    } catch {
      // not a valid secp256k1 scalar
    }
  }
  for (const m of text.matchAll(/https:\/\/[^\s"'\\,]+#startapp=slip_[^\s"'\\,]+/g)) {
    try {
      const parsed = parseSlipUrl(m[0]);
      if (parsed?.claimKey) found.add(privateKeyToAccount(parsed.claimKey).address.toLowerCase());
    } catch {
      // not a link this SDK reads
    }
  }
  return found;
}

/** Claim signers of payout slips on the mock chain whose key is neither in the state file nor in `delivered`. */
export function slipsWithoutKey(chain: PayoutChain, stateText: string, delivered = ''): string[] {
  const known = keyAddressesIn(`${stateText}\n${delivered}`);
  return chain
    .payoutSlips()
    .filter((r) => !known.has(r.claimSigner.toLowerCase()))
    .map((r) => `slip ${r.slipId} (claim signer ${r.claimSigner})`);
}

/** Every secret of the payout slips of `stateText` (claim keys without 0x, codes, salts): none may leave the server. */
export function secretsOf(stateText: string): string[] {
  if (!stateText) return [];
  const state = JSON.parse(stateText) as { pendingMints?: Array<Record<string, unknown>> };
  const out: string[] = [];
  for (const e of state.pendingMints ?? []) {
    if (typeof e.claimPrivateKey === 'string') out.push(e.claimPrivateKey.slice(2).toLowerCase());
    if (typeof e.claimCode === 'string') out.push(e.claimCode.toLowerCase(), e.claimCode.replace(/-/g, '').toLowerCase());
    if (typeof e.codeSalt === 'string') out.push(e.codeSalt.toLowerCase());
  }
  return out;
}

/** The payout journal entries of the state file at `statePath` (an empty list when there is no file or no journal). */
export function journalEntries(statePath: string): Array<Record<string, unknown>> {
  const text = readState(statePath);
  return text ? ((JSON.parse(text) as { pendingMints?: Array<Record<string, unknown>> }).pendingMints ?? []) : [];
}

/**
 * Watches every write of the state file at `statePath` (lane B2, plan 3.1 B item 9) and notes each write whose journal
 * lacks an entry (by batch id and index) that an earlier write of the file held. Restore before vi.restoreAllMocks.
 */
export function watchJournalWrites(statePath: string): { problems: string[]; writes: () => number; restore: () => void } {
  const realRename = fs.renameSync.bind(fs);
  const problems: string[] = [];
  let seen = new Set<string>();
  let writes = 0;
  const spy = vi.spyOn(fs, 'renameSync').mockImplementation((src, dest) => {
    realRename(src, dest);
    if (String(dest) !== statePath) return;
    writes += 1;
    const ids = new Set(journalEntries(statePath).map((e) => `${String(e.batchId)}:${String(e.index)}`));
    for (const id of seen) if (!ids.has(id)) problems.push(`write ${writes} dropped entry ${id}`);
    seen = new Set([...seen, ...ids]);
  });
  return { problems, writes: () => writes, restore: () => spy.mockRestore() };
}

export function gate(): { wait: Promise<void>; release: () => void } {
  let release!: () => void;
  const wait = new Promise<void>((r) => (release = r));
  return { wait, release };
}

export async function waitFor(cond: () => boolean, what: string): Promise<void> {
  for (let i = 0; i < 2000; i++) {
    if (cond()) return;
    await new Promise((r) => setTimeout(r, 2));
  }
  throw new Error(`timed out waiting for ${what}`);
}

export function urlFor(id: string, claimKey: Hex): string {
  return encodeSlipUrl({ id, amount: 5, asset: 'USDC', vault: 'v33', mode: 'open', claimKey }).webUrl;
}

export function pocketSlipRow(slipId: bigint, claimKey: Hex, amount = 5_000_000n): Omit<ChainRow, 'fromPayout' | 'vault'> {
  const creator = privateKeyToAccount(generatePrivateKey()).address;
  return {
    slipId,
    asset: USDC_BASE_ADDRESS,
    amount,
    createdAt: Math.floor(Date.now() / 1000) - 3600,
    cancelLockedUntil: 0n,
    creator,
    claimSigner: privateKeyToAccount(claimKey).address,
    refundBeneficiary: creator,
    refundFeeRequired: false,
    nonce: 0n,
    status: 1,
  };
}
