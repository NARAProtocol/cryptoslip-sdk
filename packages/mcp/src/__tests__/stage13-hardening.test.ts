import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  decodeFunctionData,
  encodeAbiParameters,
  encodeEventTopics,
  keccak256,
  parseAbi,
  parseAbiParameters,
  stringToHex,
  type Address,
  type Hex,
  type PublicClient,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import {
  BoundedAgentPolicy,
  CANONICAL_VAULT_V33_ADDRESS,
  CRYPTO_SLIP_VAULT_V32_ABI,
  MIN_CIRCLE_PAYMASTER_USDC_UNITS,
  USDC_BASE_ADDRESS,
  ZERO_ADDRESS,
  encodeSlipUrl,
  type UserOpCall,
} from '@cryptoslip/sdk';

const ERC20_TRANSFER_TEST_ABI = parseAbi(['function transfer(address to, uint256 value) returns (bool)']);
import {
  PocketSlipError,
  PocketSlipVault,
  UTXO_CONSOLIDATION_THRESHOLD,
  hardenStatePermissionsOnce,
  resetHardenedAclCacheForTests,
} from '../pocketSlip.js';

// Runtime-derived test keys (no literal 64-hex private key constants in source)
const deriveKey = (label: string): Hex => keccak256(stringToHex(label));

interface SimSlipRow {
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

function createStage13SimEnv(initialSlips: SimSlipRow[]) {
  const slips = new Map<string, SimSlipRow>();
  const referrerOf = new Map<string, Address>();
  let nextSlipId = 900n;
  const broadcastedCalls: UserOpCall[] = [];
  const receipts = new Map<Hex, { logs: Array<{ address: Address; topics: Hex[]; data: Hex }> }>();

  for (const s of initialSlips) {
    slips.set(s.slipId.toString(), { ...s });
    if (s.slipId >= nextSlipId) nextSlipId = s.slipId + 1n;
  }

  const directBroadcast = async (call: UserOpCall): Promise<Hex> => {
    broadcastedCalls.push(call);
    const txHash = keccak256(stringToHex(`stage13-sim-tx-${broadcastedCalls.length}-${call.data.slice(0, 32)}`));
    const decoded = decodeFunctionData({
      abi: CRYPTO_SLIP_VAULT_V32_ABI,
      data: call.data,
    });

    if (decoded.functionName === 'acceptWithPermit') {
      const [slipId, newHolder, newClaimSigner, keepEscrowedInVault, , , signature] = decoded.args;
      const row = slips.get(slipId.toString());
      if (!row || row.status !== 1) throw new Error('InvalidSlipStatus');
      if (signature.length === 262 && !referrerOf.has(newHolder.toLowerCase())) {
        referrerOf.set(newHolder.toLowerCase(), row.creator);
      }
      row.claimSigner = newClaimSigner;
      row.nonce += 1n;
      if (keepEscrowedInVault) {
        row.refundBeneficiary = newClaimSigner;
        row.refundFeeRequired = true;
      }
      receipts.set(txHash, { logs: [] });
      return txHash;
    }

    if (decoded.functionName === 'rearrangeAndPayWithPermits') {
      const [slipIds, , paymentAmount, merchant, changeReceiver, newChangeSigner] = decoded.args;
      let total = 0n;
      let firstRow: SimSlipRow | undefined;
      for (const id of slipIds) {
        const row = slips.get(id.toString());
        if (!row || row.status !== 1) throw new Error('InvalidSlipStatus');
        if (!firstRow) firstRow = row;
        total += row.amount;
        row.status = 4; // SPLIT
        row.nonce += 1n;
      }
      const changeAmount = total - paymentAmount;
      let changeSlipId = 0n;
      if (firstRow && changeAmount > 0n && changeReceiver.toLowerCase() === CANONICAL_VAULT_V33_ADDRESS.toLowerCase()) {
        changeSlipId = nextSlipId++;
        slips.set(changeSlipId.toString(), {
          slipId: changeSlipId,
          asset: firstRow.asset,
          amount: changeAmount,
          createdAt: 1_795_000_000,
          cancelLockedUntil: firstRow.cancelLockedUntil,
          creator: firstRow.creator,
          claimSigner: newChangeSigner,
          refundBeneficiary: newChangeSigner,
          refundFeeRequired: true,
          nonce: 0n,
          status: 1,
        });
      }
      const topics = encodeEventTopics({
        abi: CRYPTO_SLIP_VAULT_V32_ABI,
        eventName: 'SlipsRearrangedAndPaid',
        args: {
          changeSlipId,
          merchant,
        },
      });
      const data = encodeAbiParameters(parseAbiParameters('uint256[], uint256, uint256'), [
        slipIds,
        paymentAmount,
        changeAmount,
      ]);
      receipts.set(txHash, {
        logs: [{ address: CANONICAL_VAULT_V33_ADDRESS, topics: topics as Hex[], data }],
      });
      return txHash;
    }

    receipts.set(txHash, { logs: [] });
    return txHash;
  };

  const publicClient = {
    getBlock: async () => ({ timestamp: 1_795_000_200n, number: 29_100_000n }),
    getCode: async () => '0x',
    getTransactionCount: async () => 5,
    estimateFeesPerGas: async () => ({
      maxFeePerGas: 10_000_000n,
      maxPriorityFeePerGas: 1_000_000n,
    }),
    readContract: async (req: { address?: Address; functionName: string; args?: readonly unknown[] }) => {
      if (req.functionName === 'paused') return false;
      if (req.functionName === 'getNonce') return 0n;
      if (req.functionName === 'balanceOf') return MIN_CIRCLE_PAYMASTER_USDC_UNITS;
      const idStr = req.args?.[0] !== undefined ? String(req.args[0]) : '';
      const row = slips.get(idStr);
      if (req.functionName === 'slips') {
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
      if (req.functionName === 'nonces') return row ? row.nonce : 0n;
      if (req.functionName === 'refundBeneficiary') return row ? row.refundBeneficiary : ZERO_ADDRESS;
      if (req.functionName === 'refundFeeRequired') return row ? row.refundFeeRequired : false;
      if (req.functionName === 'referrerOf') {
        return referrerOf.get(String(req.args?.[0] ?? '').toLowerCase()) ?? ZERO_ADDRESS;
      }
      if (req.functionName === 'totalSlips') return nextSlipId - 1n;
      if (req.functionName === 'referralCredits') return 0n;
      throw new Error(`Unhandled readContract: ${req.functionName}`);
    },
    waitForTransactionReceipt: async ({ hash }: { hash: Hex }) => {
      const rec = receipts.get(hash) ?? { logs: [] };
      return {
        status: 'success',
        transactionHash: hash,
        blockNumber: 29_100_001n,
        logs: rec.logs,
      };
    },
  } as unknown as PublicClient;

  return { slips, referrerOf, broadcastedCalls, directBroadcast, publicClient };
}

describe('Stage 1.3.B PocketSlipVault hardening (multi-process cap, beneficiary lock, 130B 2nd slip, UTXO, Windows ACL)', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    resetHardenedAclCacheForTests();
    vi.restoreAllMocks();
    for (const dir of tempDirs.splice(0)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  const makeTempStatePath = (name = 'pocket-state.json') => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cryptoslip-stage13-'));
    tempDirs.push(dir);
    return { dir, file: path.join(dir, name) };
  };

  it('enforces shared 24h BoundedAgentPolicy cap across concurrent PocketSlipVault processes and restarts', () => {
    const { file } = makeTempStatePath();
    const opKey = deriveKey('stage13-multiprocess-op');
    const recipient = privateKeyToAccount(deriveKey('stage13-multiprocess-rec')).address;
    let clockMs = 1_700_000_000_000;

    const makeVault = () =>
      new PocketSlipVault({
        stateFilePath: file,
        operatorPrivateKey: opKey,
        policy: new BoundedAgentPolicy({
          maxPerCallUsdMicro: 3_500_000n, // $3.50
          maxDailyUsdMicro: 5_000_000n, // $5.00
          maxSpendsPerMinute: 10,
          nowMs: () => clockMs,
        }),
      });

    const procA = makeVault();
    const procB = makeVault();

    // Constructor itself must stay read-only and never write disk state before a tool/spend mutates
    expect(fs.existsSync(file)).toBe(false);

    // Process A spends $3.00 USDC
    procA.policy.authorizeAndRecordSpend({
      amount: 3_000_000n,
      asset: 'USDC',
      recipient,
    });
    expect(fs.existsSync(file)).toBe(true);

    // Process B immediately observes $3.00 already spent on disk under .lock
    const snapB1 = procB.policy.getSnapshot();
    expect(snapB1.spentDailyUsdMicro).toBe('3000000');
    expect(snapB1.remainingDailyUsdMicro).toBe('2000000');

    // Process B spends remaining $2.00 -> total $5.00
    procB.policy.authorizeAndRecordSpend({
      amount: 2_000_000n,
      asset: 'USDC',
      recipient,
    });

    // Both Process B and fresh restarted Process C reject the next $0.10 spend with DAILY_CAP_EXCEEDED
    expect(() =>
      procB.policy.authorizeAndRecordSpend({ amount: 100_000n, asset: 'USDC', recipient }),
    ).toThrow(/Daily budget exceeded/);

    const procCRestarted = makeVault();
    expect(procCRestarted.policy.getSnapshot().spentDailyUsdMicro).toBe('5000000');
    expect(() =>
      procCRestarted.policy.authorizeAndRecordSpend({ amount: 100_000n, asset: 'USDC', recipient }),
    ).toThrow(/Daily budget exceeded/);

    // Non-policy sync on Process A (e.g. registering a slip) preserves the shared policySpends on disk
    procA.registerTrackedSlip({
      slipId: '777',
      vault: 'v33',
      asset: 'USDC',
      amountUnits: '1000000',
      claimPrivateKey: deriveKey('stage13-tracked-777'),
      claimSigner: privateKeyToAccount(deriveKey('stage13-tracked-777')).address,
    });
    const procD = makeVault();
    expect(procD.policy.getSnapshot().spentDailyUsdMicro).toBe('5000000');

    // Advancing clock past 24h expires old records cleanly
    clockMs += 86_400_001;
    expect(() =>
      procD.policy.authorizeAndRecordSpend({ amount: 1_000_000n, asset: 'USDC', recipient }),
    ).not.toThrow();
  });

  it('enforces CRYPTOSLIP_BENEFICIARY_ADDRESS BENEFICIARY_LOCKED on reclaim and referral withdrawals and forwards 0%-fee refunds', async () => {
    const { file } = makeTempStatePath();
    const opKey = deriveKey('stage13-ben-op');
    const opAddr = privateKeyToAccount(opKey).address;
    const beneficiary = privateKeyToAccount(deriveKey('stage13-ben-cold')).address;
    const foreignDest = privateKeyToAccount(deriveKey('stage13-ben-foreign')).address;
    const capturedUserOps: Array<Record<string, unknown>> = [];

    const env = createStage13SimEnv([
      {
        slipId: 501n,
        asset: USDC_BASE_ADDRESS,
        amount: 2_500_000n,
        createdAt: 1_795_000_000,
        cancelLockedUntil: 0n,
        creator: opAddr,
        claimSigner: foreignDest,
        refundBeneficiary: opAddr,
        refundFeeRequired: false,
        nonce: 0n,
        status: 1,
      },
    ]);

    const bundlerFetch = async (_url: string, init: RequestInit) => {
      const body = JSON.parse(String(init.body)) as { method: string; params: unknown[] };
      if (body.method === 'pimlico_getUserOperationGasPrice') {
        return new Response(
          JSON.stringify({
            jsonrpc: '2.0',
            id: 1,
            result: { fast: { maxFeePerGas: '0x1dcd6500', maxPriorityFeePerGas: '0x1e8480' } },
          }),
        );
      }
      if (body.method === 'eth_estimateUserOperationGas') {
        return new Response(
          JSON.stringify({
            jsonrpc: '2.0',
            id: 1,
            result: {
              callGasLimit: '0x493e0',
              verificationGasLimit: '0x1fbd0',
              preVerificationGas: '0xfde8',
              paymasterVerificationGasLimit: '0x1fbd0',
              paymasterPostOpGasLimit: '0xea60',
            },
          }),
        );
      }
      if (body.method === 'eth_sendUserOperation') {
        capturedUserOps.push(body.params[0] as Record<string, unknown>);
        return new Response(
          JSON.stringify({ jsonrpc: '2.0', id: 1, result: keccak256(stringToHex('ben-uo')) }),
        );
      }
      if (body.method === 'eth_getUserOperationReceipt') {
        return new Response(
          JSON.stringify({
            jsonrpc: '2.0',
            id: 1,
            result: {
              success: true,
              receipt: { transactionHash: keccak256(stringToHex('ben-reclaim-tx')) },
            },
          }),
        );
      }
      throw new Error(`Unhandled bundler method: ${body.method}`);
    };

    const vault = new PocketSlipVault({
      stateFilePath: file,
      operatorPrivateKey: opKey,
      beneficiaryAddress: beneficiary,
      publicClient: env.publicClient,
      transportOverrides: {
        bundlerUrls: ['https://bundler.example.com/rpc'],
        bundlerFetch,
      },
    });

    // Rejects foreign `to` on both reclaimUnclaimed and withdrawReferrals with BENEFICIARY_LOCKED before touching transport
    await expect(
      vault.reclaimUnclaimed({ slipId: '501', to: foreignDest }),
    ).rejects.toMatchObject({ name: 'PocketSlipError', code: 'BENEFICIARY_LOCKED' });
    await expect(
      vault.withdrawReferrals({ to: foreignDest }),
    ).rejects.toMatchObject({ name: 'PocketSlipError', code: 'BENEFICIARY_LOCKED' });
    expect(capturedUserOps).toHaveLength(0);

    // Status exposes configured beneficiaryAddress
    const status = await vault.getStatus();
    expect(status.beneficiaryAddress).toBe(beneficiary);

    // Reclaiming without `to` runs 0%-fee refundSlip + atomic forward to `beneficiary`
    const reclaimRes = await vault.reclaimUnclaimed({ slipId: '501' });
    expect(reclaimRes.mode).toBe('reclaimed');
    expect(reclaimRes.feeUnits).toBe('0');
    expect(reclaimRes.recipient).toBe(beneficiary);
    expect(reclaimRes.refundedAmountUnits).toBe('2500000');

    expect(capturedUserOps).toHaveLength(1);
    const decodedUo = decodeFunctionData({
      abi: [
        {
          type: 'function',
          name: 'executeBatch',
          stateMutability: 'nonpayable',
          inputs: [
            {
              name: 'calls',
              type: 'tuple[]',
              components: [
                { name: 'target', type: 'address' },
                { name: 'value', type: 'uint256' },
                { name: 'data', type: 'bytes' },
              ],
            },
          ],
          outputs: [],
        },
      ] as const,
      data: capturedUserOps[0]!.callData as Hex,
    });
    const batchCalls = decodedUo.args[0] as readonly { target: Address; value: bigint; data: Hex }[];
    expect(batchCalls).toHaveLength(2);
    expect(decodeFunctionData({ abi: CRYPTO_SLIP_VAULT_V32_ABI, data: batchCalls[0]!.data }).functionName).toBe(
      'refundSlip',
    );
    const fwdDecoded = decodeFunctionData({ abi: ERC20_TRANSFER_TEST_ABI, data: batchCalls[1]!.data });
    expect(fwdDecoded.functionName).toBe('transfer');
    expect(fwdDecoded.args).toEqual([beneficiary, 2_500_000n]);
  });

  it('bootAndRotate uses 130B operatorAddress binding and cleanly loads a 2nd slip onto the same state file', async () => {
    const { file } = makeTempStatePath();
    const opKey = deriveKey('stage13-boot-op');
    const opAddr = privateKeyToAccount(opKey).address;
    const creator1 = privateKeyToAccount(deriveKey('stage13-boot-creator-1')).address;
    const creator2 = privateKeyToAccount(deriveKey('stage13-boot-creator-2')).address;
    const link1Key = deriveKey('stage13-boot-slip-1');
    const link2Key = deriveKey('stage13-boot-slip-2');
    const link1Addr = privateKeyToAccount(link1Key).address;
    const link2Addr = privateKeyToAccount(link2Key).address;

    const env = createStage13SimEnv([
      {
        slipId: 201n,
        asset: USDC_BASE_ADDRESS,
        amount: 5_000_000n,
        createdAt: 1_795_000_000,
        cancelLockedUntil: 0n,
        creator: creator1,
        claimSigner: link1Addr,
        refundBeneficiary: creator1,
        refundFeeRequired: false,
        nonce: 0n,
        status: 1,
      },
      {
        slipId: 202n,
        asset: USDC_BASE_ADDRESS,
        amount: 3_000_000n,
        createdAt: 1_795_000_010,
        cancelLockedUntil: 0n,
        creator: creator2,
        claimSigner: link2Addr,
        refundBeneficiary: creator2,
        refundFeeRequired: false,
        nonce: 0n,
        status: 1,
      },
    ]);

    const slip1Url = encodeSlipUrl({
      id: '201',
      amount: 5,
      asset: 'USDC',
      vault: 'v33',
      mode: 'open',
      claimKey: link1Key,
    }).webUrl;

    const vault1 = new PocketSlipVault({
      slipUrl: slip1Url,
      stateFilePath: file,
      operatorPrivateKey: opKey,
      publicClient: env.publicClient,
      transportOverrides: { directBroadcast: env.directBroadcast },
    });

    const boot1 = await vault1.bootAndRotate();
    expect(boot1?.bootRotated).toBe(true);
    expect(boot1?.slipId).toBe('201');
    expect(env.broadcastedCalls).toHaveLength(1);
    const accept1 = decodeFunctionData({
      abi: CRYPTO_SLIP_VAULT_V32_ABI,
      data: env.broadcastedCalls[0]!.data,
    });
    if (accept1.functionName !== 'acceptWithPermit') {
      throw new Error(`Expected acceptWithPermit, got ${accept1.functionName}`);
    }
    expect(accept1.args[1]).toBe(opAddr); // permanent operatorAddress holder
    expect(accept1.args[2]).toBe(boot1?.activeClaimSigner);
    expect(accept1.args[2]).not.toBe(opAddr); // ephemeral claimSigner
    expect(accept1.args[3]).toBe(true);
    expect((accept1.args[6].length - 2) / 2).toBe(130);
    expect(env.referrerOf.get(opAddr.toLowerCase())).toBe(creator1);

    // Load 2nd slip on the same persistent file even though referrerOf[opAddr] is already bound on-chain
    const slip2Url = encodeSlipUrl({
      id: '202',
      amount: 3,
      asset: 'USDC',
      vault: 'v33',
      mode: 'open',
      claimKey: link2Key,
    }).webUrl;

    const vault2 = new PocketSlipVault({
      slipUrl: slip2Url,
      stateFilePath: file,
      operatorPrivateKey: opKey,
      publicClient: env.publicClient,
      transportOverrides: { directBroadcast: env.directBroadcast },
    });

    const boot2 = await vault2.bootAndRotate();
    expect(boot2?.bootRotated).toBe(true);
    expect(boot2?.slipId).toBe('202');
    const status2 = await vault2.getStatus();
    expect(status2.activeSlipCount).toBe(2);

    const persisted = JSON.parse(fs.readFileSync(file, 'utf8')) as {
      trackedSlips?: Array<{ slipId: string }>;
    };
    expect(persisted.trackedSlips?.map((s) => s.slipId)).toEqual(['201', '202']);
  });

  it('auto-consolidates >= 8 same-asset slips via combineSlips and treats consolidation failure as non-fatal', async () => {
    const { file } = makeTempStatePath();
    const opKey = deriveKey('stage13-utxo-op');
    const creator = privateKeyToAccount(deriveKey('stage13-utxo-creator')).address;

    const initialSlips: SimSlipRow[] = [];
    const slipKeys: Hex[] = [];
    for (let i = 0; i < UTXO_CONSOLIDATION_THRESHOLD; i++) {
      const k = deriveKey(`stage13-utxo-slip-${i}`);
      slipKeys.push(k);
      initialSlips.push({
        slipId: BigInt(301 + i),
        asset: USDC_BASE_ADDRESS,
        amount: 1_000_000n,
        createdAt: 1_795_000_000 + i,
        cancelLockedUntil: 0n,
        creator,
        claimSigner: privateKeyToAccount(k).address,
        refundBeneficiary: privateKeyToAccount(k).address,
        refundFeeRequired: true,
        nonce: 0n,
        status: 1,
      });
    }

    const env = createStage13SimEnv(initialSlips);
    const vault = new PocketSlipVault({
      stateFilePath: file,
      operatorPrivateKey: opKey,
      publicClient: env.publicClient,
      transportOverrides: { directBroadcast: env.directBroadcast },
    });

    for (let i = 0; i < UTXO_CONSOLIDATION_THRESHOLD; i++) {
      vault.registerTrackedSlip({
        slipId: String(301 + i),
        vault: 'v33',
        asset: 'USDC',
        amountUnits: '1000000',
        claimPrivateKey: slipKeys[i]!,
        claimSigner: privateKeyToAccount(slipKeys[i]!).address,
      });
    }

    const consolidated = await vault.consolidateTrackedSlipsIfNeeded('USDC');
    expect(consolidated.consolidated).toBe(true);
    expect(consolidated.consolidatedCount).toBe(8);
    expect(consolidated.remainingSlipsForAsset).toBe(1);
    expect(consolidated.changeSlipId).toBe('900');

    const decodedCombine = decodeFunctionData({
      abi: CRYPTO_SLIP_VAULT_V32_ABI,
      data: env.broadcastedCalls[0]!.data,
    });
    if (decodedCombine.functionName !== 'rearrangeAndPayWithPermits') {
      throw new Error(`Expected rearrangeAndPayWithPermits, got ${decodedCombine.functionName}`);
    }
    expect(decodedCombine.args[0]).toHaveLength(8);
    expect(decodedCombine.args[2]).toBe(0n); // paymentAmount = 0n (pure consolidation)

    // Non-fatal fallback test: failing transport logs redacted warning and never throws
    const { file: failFile } = makeTempStatePath();
    const stderrSpy = vi.spyOn(process.stderr, 'write').mockReturnValue(true);
    const failingVault = new PocketSlipVault({
      stateFilePath: failFile,
      operatorPrivateKey: opKey,
      publicClient: env.publicClient,
      transportOverrides: {
        directBroadcast: async () => {
          throw new Error(`bundler RPC timeout while holding key ${slipKeys[0]}`);
        },
      },
    });
    for (let i = 0; i < UTXO_CONSOLIDATION_THRESHOLD; i++) {
      const id = BigInt(401 + i);
      const k = deriveKey(`stage13-fail-utxo-${i}`);
      env.slips.set(id.toString(), {
        slipId: id,
        asset: USDC_BASE_ADDRESS,
        amount: 1_000_000n,
        createdAt: 1_795_000_000,
        cancelLockedUntil: 0n,
        creator,
        claimSigner: privateKeyToAccount(k).address,
        refundBeneficiary: privateKeyToAccount(k).address,
        refundFeeRequired: true,
        nonce: 0n,
        status: 1,
      });
      failingVault.registerTrackedSlip({
        slipId: id.toString(),
        vault: 'v33',
        asset: 'USDC',
        amountUnits: '1000000',
        claimPrivateKey: k,
        claimSigner: privateKeyToAccount(k).address,
      });
    }

    const failedResult = await failingVault.consolidateTrackedSlipsIfNeeded('USDC');
    expect(failedResult.consolidated).toBe(false);
    expect(failedResult.consolidatedCount).toBe(0);
    expect(failedResult.remainingSlipsForAsset).toBe(8);
    expect(failedResult.warning).toBeDefined();
    expect(failedResult.warning).not.toContain(slipKeys[0]!.slice(2));
    expect(stderrSpy).toHaveBeenCalled();
  });

  it('hardens Windows ACL once per process path via icacls and falls back gracefully on errors or POSIX', () => {
    const { dir, file } = makeTempStatePath();
    const calls: Array<{ cmd: string; args: readonly string[] }> = [];
    const runner = (cmd: string, args: readonly string[]) => {
      calls.push({ cmd, args });
    };

    // Directory ACL runs strictly once per path per process
    expect(
      hardenStatePermissionsOnce(dir, true, { platform: 'win32', runner, principal: 'TEST\\agent' }),
    ).toBe(true);
    expect(
      hardenStatePermissionsOnce(dir, true, { platform: 'win32', runner, principal: 'TEST\\agent' }),
    ).toBe(false);
    expect(calls).toHaveLength(1);
    expect(calls[0]).toEqual({
      cmd: 'icacls',
      args: [path.resolve(dir), '/inheritance:r', '/grant:r', 'TEST\\agent:(OI)(CI)F'],
    });

    // File ACL runs strictly once per path per process
    expect(
      hardenStatePermissionsOnce(file, false, { platform: 'win32', runner, principal: 'TEST\\agent' }),
    ).toBe(true);
    expect(
      hardenStatePermissionsOnce(file, false, { platform: 'win32', runner, principal: 'TEST\\agent' }),
    ).toBe(false);
    expect(calls).toHaveLength(2);
    expect(calls[1]).toEqual({
      cmd: 'icacls',
      args: [path.resolve(file), '/inheritance:r', '/grant:r', 'TEST\\agent:(F)'],
    });

    // Non-win32 skips icacls completely
    resetHardenedAclCacheForTests();
    expect(
      hardenStatePermissionsOnce(dir, true, { platform: 'linux', runner, principal: 'TEST\\agent' }),
    ).toBe(false);
    expect(calls).toHaveLength(2);

    // Error fallback does not throw and strips secrets from stderr warning
    const stderrSpy = vi.spyOn(process.stderr, 'write').mockReturnValue(true);
    const leaked = deriveKey('stage13-win-err-secret');
    expect(
      hardenStatePermissionsOnce(dir, true, {
        platform: 'win32',
        principal: 'TEST\\agent',
        runner: () => {
          throw new Error(`icacls denied with token ${leaked}`);
        },
      }),
    ).toBe(false);
    const logged = stderrSpy.mock.calls.map((c) => String(c[0])).join('');
    expect(logged).toContain('Windows ACL warning');
    expect(logged).not.toContain(leaked.slice(2));
  });

  it('CRYPTOSLIP_DISABLE_AUTO_CONSOLIDATE=1 and disableAutoConsolidate skip UTXO rearrangement even with >= 8 slips', async () => {
    const { file } = makeTempStatePath();
    const opKey = deriveKey('stage22-no-consolidate-op');
    const creator = privateKeyToAccount(deriveKey('stage22-no-consolidate-creator')).address;
    const env = createStage13SimEnv([]);

    const prevEnv = process.env.CRYPTOSLIP_DISABLE_AUTO_CONSOLIDATE;
    process.env.CRYPTOSLIP_DISABLE_AUTO_CONSOLIDATE = '1';
    try {
      const vault = new PocketSlipVault({
        stateFilePath: file,
        operatorPrivateKey: opKey,
        publicClient: env.publicClient,
        transportOverrides: { directBroadcast: env.directBroadcast },
      });

      for (let i = 0; i < 9; i++) {
        const id = BigInt(700 + i);
        const k = deriveKey(`stage22-slip-${i}`);
        const signerAddr = privateKeyToAccount(k).address;
        env.slips.set(id.toString(), {
          slipId: id,
          asset: USDC_BASE_ADDRESS,
          amount: 1_000_000n,
          createdAt: 1_795_000_000,
          cancelLockedUntil: 0n,
          creator,
          claimSigner: signerAddr,
          refundBeneficiary: signerAddr,
          refundFeeRequired: true,
          nonce: 0n,
          status: 1,
        });
        vault.registerTrackedSlip({
          slipId: id.toString(),
          vault: 'v33',
          asset: 'USDC',
          amountUnits: '1000000',
          claimPrivateKey: k,
          claimSigner: signerAddr,
        });
      }

      const res = await vault.consolidateTrackedSlipsIfNeeded('USDC');
      expect(res.consolidated).toBe(false);
      expect(res.consolidatedCount).toBe(0);
      expect(res.remainingSlipsForAsset).toBe(9);
      expect(env.broadcastedCalls).toHaveLength(0);

      const status = await vault.getStatus();
      expect(status.autoConsolidateDisabled).toBe(true);
    } finally {
      if (prevEnv === undefined) delete process.env.CRYPTOSLIP_DISABLE_AUTO_CONSOLIDATE;
      else process.env.CRYPTOSLIP_DISABLE_AUTO_CONSOLIDATE = prevEnv;
    }
  });
});

// Keep PocketSlipError referenced for instanceof checks / IDE unused checks if needed
void PocketSlipError;
