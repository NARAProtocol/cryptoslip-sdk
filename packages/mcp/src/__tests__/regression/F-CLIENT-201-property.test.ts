// Property test for finding F-CLIENT-201 (run sdk-mcp-2026-11-22, fix group 1, lane E job 2).
// Deterministic seeded generator (>= 200 cases, zero new dependencies) asserting the core invariant:
// across random combinations of stateFilePath (absent/default, empty, blank, relative/absolute writable/unwritable),
// operatorPrivateKey (absent, blank, explicit), container runtime (true/false), walletClient (true/false),
// and every irreversible tool (bootAndRotate, payMerchantOrX402, payHuman revocable/noTakeBack,
// batchPayout revocable/noTakeBack, reclaimUnclaimed, withdrawReferrals), NOTHING is ever broadcast or sent
// unless the key that the step depends on will survive a restart.
// Never touches the operator's real home directory.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import {
  decodeFunctionData,
  encodeAbiParameters,
  encodeEventTopics,
  keccak256,
  parseAbiParameters,
  stringToHex,
  type Address,
  type Hex,
  type PublicClient,
} from 'viem';
import { base } from 'viem/chains';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import {
  CANONICAL_VAULT_V33_ADDRESS,
  CRYPTO_SLIP_VAULT_V32_ABI,
  RelayGatewayClient,
  USDC_BASE_ADDRESS,
  ZERO_ADDRESS,
  encodeSlipUrl,
  type UserOpCall,
} from '@cryptoslip/sdk';
import * as pocketSlipModule from '../../pocketSlip.js';
import {
  PocketSlipVault,
  type PocketSlipVaultConfig,
} from '../../pocketSlip.js';

function withOptionalPayoutRequestContext<T>(
  ctx: { signal?: AbortSignal; onProgress?: (message: string) => void },
  fn: () => Promise<T>,
): Promise<T> {
  const runner = (
    pocketSlipModule as {
      runWithPayoutRequestContext?: <R>(
        c: { signal?: AbortSignal; onProgress?: (message: string) => void },
        f: () => Promise<R>,
      ) => Promise<R>;
    }
  ).runWithPayoutRequestContext;
  return typeof runner === 'function' ? runner(ctx, fn) : fn();
}

const SEED = 0x51a9c201;
const CASE_COUNT = 240;

const REAL_DEFAULT_STATE_FILE = path.join(os.homedir(), '.cryptoslip-mcp', 'pocket-state.json');
const statOrNull = (p: string): { mtimeMs: number; size: number } | null => {
  try {
    const s = fs.statSync(p);
    return { mtimeMs: s.mtimeMs, size: s.size };
  } catch {
    return null;
  }
};
const REAL_DEFAULT_BEFORE = statOrNull(REAL_DEFAULT_STATE_FILE);

function mulberry32(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function pick<T>(rng: () => number, list: readonly T[]): T {
  return list[Math.floor(rng() * list.length)]!;
}

type StatePathKind =
  | 'default'
  | 'empty'
  | 'blank'
  | 'relative-writable'
  | 'relative-unwritable'
  | 'absolute-writable'
  | 'absolute-unwritable';

type OperatorKeyKind = 'absent' | 'blank' | 'explicit';

type ToolKind =
  | 'bootAndRotate'
  | 'payMerchantOrX402'
  | 'payHuman-revocable'
  | 'payHuman-noTakeBack'
  | 'batchPayout-revocable'
  | 'batchPayout-noTakeBack'
  | 'reclaimUnclaimed'
  | 'withdrawReferrals';

interface GeneratedCase {
  index: number;
  statePathKind: StatePathKind;
  operatorKeyKind: OperatorKeyKind;
  inContainer: boolean;
  hasWalletClient: boolean;
  tool: ToolKind;
}

const STATE_PATH_KINDS: readonly StatePathKind[] = [
  'default',
  'empty',
  'blank',
  'relative-writable',
  'relative-unwritable',
  'absolute-writable',
  'absolute-unwritable',
];

const OPERATOR_KEY_KINDS: readonly OperatorKeyKind[] = ['absent', 'blank', 'explicit'];

const TOOL_KINDS: readonly ToolKind[] = [
  'bootAndRotate',
  'payMerchantOrX402',
  'payHuman-revocable',
  'payHuman-noTakeBack',
  'batchPayout-revocable',
  'batchPayout-noTakeBack',
  'reclaimUnclaimed',
  'withdrawReferrals',
];

function generateCases(): GeneratedCase[] {
  const rng = mulberry32(SEED);
  const out: GeneratedCase[] = [];
  for (let i = 0; i < CASE_COUNT; i++) {
    out.push({
      index: i,
      statePathKind: pick(rng, STATE_PATH_KINDS),
      operatorKeyKind: pick(rng, OPERATOR_KEY_KINDS),
      inContainer: rng() < 0.5,
      hasWalletClient: rng() < 0.5,
      tool: pick(rng, TOOL_KINDS),
    });
  }
  return out;
}

/**
 * Specification of whether the state file on disk is usable for durable persistence
 * under the exact rules of F-CLIENT-201 (plan 3.1 C) and payout journaling (plan 3.1 B).
 */
function diskIsDurable(c: GeneratedCase): boolean {
  if (c.statePathKind === 'empty' || c.statePathKind === 'blank') return false;
  if (c.statePathKind === 'relative-unwritable' || c.statePathKind === 'absolute-unwritable') return false;
  if (c.statePathKind === 'default' && c.inContainer) return false;
  return true;
}

/**
 * Specification of whether the step's key will survive a restart.
 * - bootAndRotate & payMerchantOrX402: always need an operator key OR durable disk (walletClient does not back rotated/change keys).
 * - payHuman-noTakeBack & batchPayout-noTakeBack: ALWAYS need durable disk for the random payout key (operator key alone cannot re-derive random payout keys).
 * - payHuman-revocable & batchPayout-revocable & reclaimUnclaimed & withdrawReferrals:
 *   safe with durable disk, OR explicit operator key, OR walletClient (which signs & pays for wallet-funded operations).
 */
function keyWillSurviveRestart(c: GeneratedCase): boolean {
  const hasExplicitOpKey = c.operatorKeyKind === 'explicit';
  const hasDisk = diskIsDurable(c);

  if (c.tool === 'bootAndRotate' || c.tool === 'payMerchantOrX402') {
    return hasExplicitOpKey || hasDisk;
  }
  if (c.tool === 'payHuman-noTakeBack' || c.tool === 'batchPayout-noTakeBack') {
    // Irrevocable payout slip keys are random and cannot be rebuilt from the operator key.
    // Furthermore, without walletClient, operator-address funding also requires operator durability (covered by hasDisk).
    return hasDisk;
  }
  // payHuman-revocable, batchPayout-revocable, reclaimUnclaimed, withdrawReferrals
  return hasDisk || hasExplicitOpKey || c.hasWalletClient;
}

function createHarness(claimKey: Hex, preRotated: boolean, walletKey: Hex) {
  const claimAddr = privateKeyToAccount(claimKey).address;
  const walletAccount = privateKeyToAccount(walletKey);
  const creator = walletAccount.address;
  let nextSlipId = 700n;
  const slips = new Map<
    string,
    {
      slipId: bigint;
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
    }
  >();

  // Slip 100: active pocket slip; Slip 101: revocable slip for reclaimUnclaimed
  slips.set('100', {
    slipId: 100n,
    asset: USDC_BASE_ADDRESS,
    amount: 5_000_000n,
    createdAt: 1_795_000_000,
    cancelLockedUntil: 0n,
    creator,
    claimSigner: claimAddr,
    refundBeneficiary: creator,
    refundFeeRequired: preRotated,
    nonce: preRotated ? 1n : 0n,
    status: 1,
  });
  slips.set('101', {
    slipId: 101n,
    asset: USDC_BASE_ADDRESS,
    amount: 2_000_000n,
    createdAt: 1_795_000_000,
    cancelLockedUntil: 0n,
    creator,
    claimSigner: claimAddr,
    refundBeneficiary: creator,
    refundFeeRequired: false,
    nonce: 0n,
    status: 1,
  });

  const sentCalls: string[] = [];
  const receipts = new Map<Hex, { logs: Array<{ address: Address; topics: Hex[]; data: Hex }> }>();

  const directBroadcast = async (call: UserOpCall): Promise<Hex> => {
    sentCalls.push(`direct:${call.to}`);
    const txHash = keccak256(stringToHex(`prop-tx-${sentCalls.length}`));
    const decoded = decodeFunctionData({ abi: CRYPTO_SLIP_VAULT_V32_ABI, data: call.data });
    if (decoded.functionName === 'acceptWithPermit') {
      const [slipId, , newClaimSigner, keepEscrowed] = decoded.args;
      const row = slips.get(slipId.toString());
      if (row) {
        row.claimSigner = newClaimSigner;
        row.nonce += 1n;
        if (keepEscrowed) row.refundFeeRequired = true;
      }
      receipts.set(txHash, { logs: [] });
      return txHash;
    }
    if (decoded.functionName === 'splitAndPayWithPermit') {
      const [slipId, paymentAmount, merchant, changeReceiver, newChangeSigner] = decoded.args;
      const row = slips.get(slipId.toString());
      if (row) {
        row.status = 4;
        row.nonce += 1n;
        const changeAmount = row.amount - paymentAmount;
        let changeSlipId = 0n;
        if (changeAmount > 0n && changeReceiver.toLowerCase() === CANONICAL_VAULT_V33_ADDRESS.toLowerCase()) {
          changeSlipId = nextSlipId++;
          slips.set(changeSlipId.toString(), {
            slipId: changeSlipId,
            asset: row.asset,
            amount: changeAmount,
            createdAt: 1_795_000_000,
            cancelLockedUntil: row.cancelLockedUntil,
            creator: row.creator,
            claimSigner: newChangeSigner,
            refundBeneficiary: newChangeSigner,
            refundFeeRequired: true,
            nonce: 0n,
            status: 1,
          });
        }
        const topics = encodeEventTopics({
          abi: CRYPTO_SLIP_VAULT_V32_ABI,
          eventName: 'SlipSplitAndPaid',
          args: { originalSlipId: slipId, changeSlipId, merchant },
        });
        const data = encodeAbiParameters(parseAbiParameters('uint256, uint256'), [paymentAmount, changeAmount]);
        receipts.set(txHash, { logs: [{ address: CANONICAL_VAULT_V33_ADDRESS, topics: topics as Hex[], data }] });
      }
      return txHash;
    }
    receipts.set(txHash, { logs: [] });
    return txHash;
  };

  const mockPublicClient = {
    getBlock: async () => ({ timestamp: 1_795_000_100n, number: 28_500_000n }),
    getCode: async () => '0x',
    readContract: async (args: { address: Address; functionName: string; args?: readonly unknown[] }) => {
      const idStr = args.args?.[0] !== undefined ? String(args.args[0]) : '';
      const row = slips.get(idStr);
      if (args.functionName === 'slips') {
        if (!row) return [ZERO_ADDRESS, 0n, 0, 0, ZERO_ADDRESS, ZERO_ADDRESS, 0] as const;
        return [
          row.asset,
          row.amount,
          row.createdAt,
          Number(row.cancelLockedUntil),
          row.creator,
          row.claimSigner,
          row.status,
        ] as const;
      }
      if (args.functionName === 'nonces') return row ? row.nonce : 0n;
      if (args.functionName === 'refundBeneficiary') return row ? row.refundBeneficiary : ZERO_ADDRESS;
      if (args.functionName === 'refundFeeRequired') return row ? row.refundFeeRequired : false;
      if (args.functionName === 'referralCredits') return 500_000n;
      if (args.functionName === 'totalSlips') return nextSlipId - 1n;
      if (args.functionName === 'balanceOf') return 10_000_000n;
      return 0n;
    },
    waitForTransactionReceipt: async ({ hash }: { hash: Hex }) => ({
      status: 'success',
      transactionHash: hash,
      blockNumber: 28_500_001n,
      logs: (receipts.get(hash) ?? { logs: [] }).logs,
    }),
  } as unknown as PublicClient;

  const relayClient = new RelayGatewayClient({
    fetchFn: async (url: unknown) => {
      sentCalls.push(`relay:${String(url)}`);
      return new Response('offline', { status: 503 });
    },
  });

  const bundlerFetch = (async (url: unknown) => {
    sentCalls.push(`bundler:${String(url)}`);
    return new Response('offline', { status: 503 });
  }) as unknown as typeof fetch;

  const customBatchExecutor = (async (opts: {
    items: Array<{ amount: bigint; noTakeBack?: boolean }>;
    onBeforeBroadcast?: (prepared: unknown) => void | Promise<void>;
  }) => {
    const mintedKey = generatePrivateKey();
    const mintedSigner = privateKeyToAccount(mintedKey).address;
    const prepared = {
      vault: 'v33',
      vaultAddress: CANONICAL_VAULT_V33_ADDRESS,
      creator,
      slips: opts.items.map((item, idx) => ({
        index: idx,
        vault: 'v33',
        vaultAddress: CANONICAL_VAULT_V33_ADDRESS,
        asset: 'USDC',
        grossAmountUnits: item.amount,
        guaranteedNetClaimUnits: item.amount,
        humanAmount: 1,
        mode: 'open',
        cancelLockedUntil: item.noTakeBack ? 9_999_999_999n : 0n,
        creator,
        claimPrivateKey: mintedKey,
        claimSigner: mintedSigner,
        validBefore: 1_795_003_600n,
      })),
      transactions: [{ strategy: 'multicall3_erc20', slipIndices: opts.items.map((_, idx) => idx) }],
    };
    await opts.onBeforeBroadcast?.(prepared);
    sentCalls.push('batchExecutor');
    const txHash = keccak256(stringToHex(`prop-batch-${sentCalls.length}`));
    const url = encodeSlipUrl({ id: '905', amount: 1, asset: 'USDC', vault: 'v33', mode: 'open', claimKey: mintedKey }).webUrl;
    return {
      prepared,
      txHashes: [txHash],
      mintedSlips: opts.items.map((item, idx) => ({
        index: idx,
        slipId: String(905 + idx),
        txHash,
        blockNumber: 28_500_010,
        vault: 'v33',
        vaultAddress: CANONICAL_VAULT_V33_ADDRESS,
        creator,
        asset: 'USDC',
        grossAmountUnits: item.amount.toString(),
        guaranteedNetClaimUnits: item.amount.toString(),
        humanAmount: 1,
        mode: 'open',
        cancelLockedUntil: item.noTakeBack ? 9_999_999_999 : 0,
        claimSigner: mintedSigner,
        payload: 'slip_905',
        url,
        sovereignUrl: url,
        telegramUrl: null,
      })),
      csv: '',
      json: '[]',
    };
  }) as unknown as NonNullable<PocketSlipVaultConfig['customBatchExecutor']>;

  const walletClient = {
    account: walletAccount,
    chain: base,
    sendTransaction: async (tx: { to: Address; data: Hex }) => {
      sentCalls.push(`wallet:${tx.to}`);
      const txHash = keccak256(stringToHex(`prop-wallet-${sentCalls.length}`));
      receipts.set(txHash, { logs: [] });
      return txHash;
    },
    writeContract: async (args: { functionName: string }) => {
      sentCalls.push(`writeContract:${args.functionName}`);
      const txHash = keccak256(stringToHex(`prop-write-${sentCalls.length}`));
      receipts.set(txHash, { logs: [] });
      return txHash;
    },
  } as unknown as NonNullable<PocketSlipVaultConfig['walletClient']>;

  return { sentCalls, mockPublicClient, directBroadcast, relayClient, bundlerFetch, customBatchExecutor, walletClient };
}

describe('F-CLIENT-201 property test: zero broadcasts unless key survives restart (240 seeded cases)', () => {
  const rootDir = fs.mkdtempSync(path.join(os.tmpdir(), 'f201-prop-'));
  const savedEnv = {
    HOME: process.env.HOME,
    USERPROFILE: process.env.USERPROFILE,
    CRYPTOSLIP_STATE_PATH: process.env.CRYPTOSLIP_STATE_PATH,
    CRYPTOSLIP_OPERATOR_KEY: process.env.CRYPTOSLIP_OPERATOR_KEY,
    CRYPTOSLIP_URL: process.env.CRYPTOSLIP_URL,
  };
  const savedCwd = process.cwd();

  afterAll(() => {
    process.chdir(savedCwd);
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    fs.rmSync(rootDir, { recursive: true, force: true });
  });

  it(`holds across ${CASE_COUNT} deterministic generated configurations (seed 0x${SEED.toString(16)})`, async () => {
    const cases = generateCases();
    expect(cases.length).toBeGreaterThanOrEqual(200);

    let refusedCount = 0;
    let allowedCount = 0;

    // Work inside rootDir so relative paths never pollute the repo tree.
    process.chdir(rootDir);

    for (const c of cases) {
      const caseDir = fs.mkdtempSync(path.join(rootDir, `c${c.index}-`));
      const fakeHome = path.join(caseDir, 'home');
      fs.mkdirSync(fakeHome, { recursive: true });
      process.env.HOME = fakeHome;
      process.env.USERPROFILE = fakeHome;
      delete process.env.CRYPTOSLIP_STATE_PATH;
      delete process.env.CRYPTOSLIP_OPERATOR_KEY;
      delete process.env.CRYPTOSLIP_URL;

      // Blocker file used as a directory parent -> deterministically unwritable on both Windows and POSIX.
      const blockerFile = path.join(caseDir, 'blocker');
      fs.writeFileSync(blockerFile, 'not-a-directory');

      let stateFilePath: string | null | undefined;
      switch (c.statePathKind) {
        case 'default':
          stateFilePath = undefined;
          break;
        case 'empty':
          stateFilePath = '';
          break;
        case 'blank':
          stateFilePath = '   \t  ';
          break;
        case 'relative-writable':
          stateFilePath = path.relative(rootDir, path.join(caseDir, 'rel-state.json'));
          break;
        case 'relative-unwritable':
          stateFilePath = path.relative(rootDir, path.join(blockerFile, 'rel-state.json'));
          break;
        case 'absolute-writable':
          stateFilePath = path.join(caseDir, 'abs-state.json');
          break;
        case 'absolute-unwritable':
          stateFilePath = path.join(blockerFile, 'abs-state.json');
          break;
      }

      const explicitOpKey = generatePrivateKey();
      let operatorPrivateKey: Hex | undefined;
      if (c.operatorKeyKind === 'explicit') {
        operatorPrivateKey = explicitOpKey;
      } else if (c.operatorKeyKind === 'blank') {
        process.env.CRYPTOSLIP_OPERATOR_KEY = '   \t  ';
      }

      const claimKey = generatePrivateKey();
      const walletKey = generatePrivateKey();
      const needsPocketSlip = c.tool === 'bootAndRotate' || c.tool === 'payMerchantOrX402';
      const preRotated = c.tool === 'payMerchantOrX402';
      const harness = createHarness(claimKey, preRotated, walletKey);
      const slipUrl = needsPocketSlip
        ? encodeSlipUrl({ id: '100', amount: 5, asset: 'USDC', vault: 'v33', mode: 'open', claimKey }).webUrl
        : undefined;

      const vault = new PocketSlipVault({
        ...(slipUrl ? { slipUrl } : {}),
        ...(stateFilePath !== undefined ? { stateFilePath } : {}),
        ...(operatorPrivateKey !== undefined ? { operatorPrivateKey } : {}),
        ...(c.hasWalletClient ? { walletClient: harness.walletClient } : {}),
        publicClient: harness.mockPublicClient,
        isContainer: c.inContainer,
        policy: {
          allowOutboundSlipLinks: true,
          maxPerCallUsdMicro: 10_000_000n,
          maxDailyUsdMicro: 50_000_000n,
          maxSpendsPerMinute: 100,
        },
        transportOverrides: {
          directBroadcast: harness.directBroadcast,
          relayClient: harness.relayClient,
          bundlerFetch: harness.bundlerFetch,
          bundlerUrls: ['https://bundler.invalid/rpc'],
        },
        customBatchExecutor: harness.customBatchExecutor,
      });

      const merchant = privateKeyToAccount(generatePrivateKey()).address;
      const runTool = async (): Promise<void> => {
        const reqCtx = { signal: new AbortController().signal };
        switch (c.tool) {
          case 'bootAndRotate':
            await vault.bootAndRotate();
            return;
          case 'payMerchantOrX402':
            await vault.payMerchantOrX402({ recipient: merchant, amount: '0.25' });
            return;
          case 'payHuman-revocable':
            await withOptionalPayoutRequestContext(reqCtx, () =>
              vault.payHuman({ amount: '1', asset: 'USDC', noTakeBack: false }),
            );
            return;
          case 'payHuman-noTakeBack':
            await withOptionalPayoutRequestContext(reqCtx, () =>
              vault.payHuman({ amount: '1', asset: 'USDC', noTakeBack: true }),
            );
            return;
          case 'batchPayout-revocable':
            await withOptionalPayoutRequestContext(reqCtx, () =>
              vault.batchPayout({ items: [{ amount: '1', asset: 'USDC', noTakeBack: false }] }),
            );
            return;
          case 'batchPayout-noTakeBack':
            await withOptionalPayoutRequestContext(reqCtx, () =>
              vault.batchPayout({ items: [{ amount: '1', asset: 'USDC', noTakeBack: true }] }),
            );
            return;
          case 'reclaimUnclaimed':
            await vault.reclaimUnclaimed({ slipId: '101' });
            return;
          case 'withdrawReferrals':
            await vault.withdrawReferrals({ to: merchant, assets: ['USDC'] });
            return;
        }
      };

      const expectedSurvives = keyWillSurviveRestart(c);
      const label = `seed=0x${SEED.toString(16)} case=${JSON.stringify(c)}`;

      let caught: (Error & { code?: string }) | null = null;
      try {
        await runTool();
      } catch (err) {
        caught = err as Error & { code?: string };
      }

      if (!expectedSurvives) {
        refusedCount++;
        expect(caught, `${label}: expected refusal when key cannot survive`).not.toBeNull();
        expect(harness.sentCalls, `${label}: MUST broadcast nothing when key cannot survive`).toEqual([]);
        expect(caught!.code, `${label}: wrong error code (${caught!.message})`).toBe('KEY_PERSISTENCE_REQUIRED');
      } else {
        allowedCount++;
        expect(
          caught?.code,
          `${label}: must NOT refuse with KEY_PERSISTENCE_REQUIRED when key survives (got: ${caught?.message})`,
        ).not.toBe('KEY_PERSISTENCE_REQUIRED');
      }
    }

    // Sanity check that the generator exercised both refused and allowed configurations meaningfully
    expect(refusedCount).toBeGreaterThan(50);
    expect(allowedCount).toBeGreaterThan(50);
    // And never touched the operator's real home directory
    expect(statOrNull(REAL_DEFAULT_STATE_FILE)).toEqual(REAL_DEFAULT_BEFORE);
  }, 60_000);
});
