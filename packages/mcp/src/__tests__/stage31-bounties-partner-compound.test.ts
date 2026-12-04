import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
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
  type Hex,
  type PublicClient,
  type WalletClient,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import {
  BoundedAgentPolicy,
  CANONICAL_VAULT_V33_ADDRESS,
  CRYPTO_SLIP_VAULT_V32_ABI,
  NARA_BASE_ADDRESS,
  REFERRAL_BIND_MINIMUMS_V33,
  RelayGatewayClient,
  USDC_BASE_ADDRESS,
  ZERO_ADDRESS,
  encodeSlipUrl,
  type BatchPayoutExecutionResult,
  type ExecuteBatchPayoutOptions,
  type MintedPayoutSlipRecord,
  type PreparedBatchPayout,
  type PreparedPayoutSlip,
} from '@cryptoslip/sdk';
import { PocketSlipVault, type PocketSlipPersistedState } from '../pocketSlip.js';
import { createCryptoSlipMcpServer } from '../server.js';

const deriveKey = (label: string): Hex => keccak256(stringToHex(label));

interface MockSlip {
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

describe('Stage 3.B MCP: CRYPTOSLIP_PARTNER_SLIP auto-bind, claim bounties lifecycle & compound referrals', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    for (const dir of tempDirs.splice(0)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  function makeTempStateFile(name = 'pocket-state.json'): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cryptoslip-s3b-mcp-'));
    tempDirs.push(dir);
    return path.join(dir, name);
  }

  it('auto-binds operator to 0.000001 NARA partner slip on boot, stays 0-gas idempotent on restart, and skips invalid slips non-fatally', async () => {
    const partnerCreatorKey = deriveKey('mcp-s3b-partner-creator');
    const partnerSlipKey = deriveKey('mcp-s3b-partner-slip-key');
    const operatorKey = deriveKey('mcp-s3b-partner-op');
    const partnerAddr = privateKeyToAccount(partnerCreatorKey).address;
    const partnerSlipSigner = privateKeyToAccount(partnerSlipKey).address;
    const operatorAddr = privateKeyToAccount(operatorKey).address;

    const partnerUrl = encodeSlipUrl({
      id: '4201',
      amount: 0.000001,
      asset: 'NARA',
      vault: 'v33',
      mode: 'open',
      claimKey: partnerSlipKey,
    }).webUrl;

    const referrerMap = new Map<string, Address>();
    let partnerStatus = 1;
    let relayPosts = 0;

    const publicClient = {
      getBlock: async () => ({ timestamp: 1_800_000_000n, number: 30_100_000n }),
      getCode: async () => '0x',
      readContract: async (req: { functionName: string; args?: readonly unknown[] }) => {
        if (req.functionName === 'referrerOf') {
          return referrerMap.get(String(req.args?.[0] ?? '').toLowerCase()) ?? ZERO_ADDRESS;
        }
        if (req.functionName === 'paused') return false;
        if (req.functionName === 'nonces') return 0n;
        if (req.functionName === 'slips') {
          return [
            NARA_BASE_ADDRESS,
            REFERRAL_BIND_MINIMUMS_V33.NARA,
            1_799_999_900,
            0,
            partnerAddr,
            partnerSlipSigner,
            partnerStatus,
          ] as const;
        }
        if (req.functionName === 'refundBeneficiary') return partnerAddr;
        if (req.functionName === 'refundFeeRequired') return false;
        throw new Error(`Unhandled readContract: ${req.functionName}`);
      },
      waitForTransactionReceipt: async ({ hash }: { hash: Hex }) => ({
        status: 'success',
        transactionHash: hash,
        blockNumber: 30_100_001n,
        logs: [],
      }),
    } as unknown as PublicClient;

    const relayClient = new RelayGatewayClient({
      gatewayUrls: ['https://relay.example.invalid'],
      fetchFn: async (_url, init) => {
        relayPosts += 1;
        const body = JSON.parse(String(init?.body ?? '{}')) as { signature?: string };
        expect((String(body.signature).length - 2) / 2).toBe(130);
        referrerMap.set(operatorAddr.toLowerCase(), partnerAddr);
        return new Response(
          JSON.stringify({ ok: true, txHash: keccak256(stringToHex('mcp-partner-bind-tx')) }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      },
    });

    const stateFilePath = makeTempStateFile();
    const vault = new PocketSlipVault({
      stateFilePath,
      operatorPrivateKey: operatorKey,
      partnerSlipUrl: partnerUrl,
      publicClient,
      transportOverrides: { relayClient },
    });

    const status1 = await vault.getStatus();
    expect(status1.partnerReferrer).toBe(partnerAddr);
    expect(status1.partnerBindWarning).toBeUndefined();
    expect(relayPosts).toBe(1);

    const persisted = JSON.parse(fs.readFileSync(stateFilePath, 'utf8')) as PocketSlipPersistedState;
    expect(persisted.partnerReferrer).toBe(partnerAddr);

    // Restarting on same state file is a zero-gas no-op (relayPosts stays 1)
    const restarted = new PocketSlipVault({
      stateFilePath,
      operatorPrivateKey: operatorKey,
      partnerSlipUrl: partnerUrl,
      publicClient,
      transportOverrides: { relayClient },
    });
    const status2 = await restarted.getStatus();
    expect(status2.partnerReferrer).toBe(partnerAddr);
    expect(relayPosts).toBe(1);

    // Spent / inactive partner slip in a fresh state file is non-fatal and sets redacted partnerBindWarning
    partnerStatus = 2; // CASHED
    referrerMap.clear();
    const freshState = makeTempStateFile('spent-state.json');
    const warnVault = new PocketSlipVault({
      stateFilePath: freshState,
      operatorPrivateKey: operatorKey,
      partnerSlipUrl: partnerUrl,
      publicClient,
      transportOverrides: { relayClient },
    });
    const status3 = await warnVault.getStatus();
    expect(status3.partnerReferrer).toBeNull();
    expect(status3.partnerBindWarning).toBeDefined();
    expect(status3.partnerBindWarning).not.toContain(partnerSlipKey.slice(2));
  });

  it('runs full cryptoslip_create_claim_bounty + cryptoslip_settle_claim_bounty (pay_address, release_link, reclaim with BENEFICIARY_LOCKED) without leaking # secrets', async () => {
    const operatorKey = deriveKey('mcp-s3b-bounty-op');
    const beneficiaryKey = deriveKey('mcp-s3b-bounty-cold');
    const workerKey = deriveKey('mcp-s3b-bounty-worker');
    const operatorAccount = privateKeyToAccount(operatorKey);
    const beneficiaryAddr = privateKeyToAccount(beneficiaryKey).address;
    const workerAddr = privateKeyToAccount(workerKey).address;

    const slips = new Map<string, MockSlip>();
    let nextId = 5000n;
    const txBroadcasted: Array<{ fn: string; data: Hex }> = [];

    const publicClient = {
      getBlock: async () => ({ timestamp: 1_800_000_000n, number: 30_200_000n }),
      getBalance: async () => 1_000_000_000_000_000n,
      getCode: async () => '0x',
      readContract: async (req: { functionName: string; args?: readonly unknown[] }) => {
        if (req.functionName === 'balanceOf') return 0n;
        if (req.functionName === 'paused') return false;
        if (req.functionName === 'nonces') {
          return slips.get(String(req.args?.[0] ?? ''))?.nonce ?? 0n;
        }
        if (req.functionName === 'slips') {
          const row = slips.get(String(req.args?.[0] ?? ''));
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
        if (req.functionName === 'refundBeneficiary') {
          return slips.get(String(req.args?.[0] ?? ''))?.refundBeneficiary ?? ZERO_ADDRESS;
        }
        if (req.functionName === 'refundFeeRequired') {
          return slips.get(String(req.args?.[0] ?? ''))?.refundFeeRequired ?? false;
        }
        throw new Error(`Unhandled readContract: ${req.functionName}`);
      },
      waitForTransactionReceipt: async ({ hash }: { hash: Hex }) => ({
        status: 'success',
        transactionHash: hash,
        blockNumber: 30_200_001n,
        logs: [],
      }),
    } as unknown as PublicClient;

    const walletClient = {
      account: operatorAccount,
      chain: { id: 8453 },
      sendTransaction: async (tx: { to: Address; data: Hex }) => {
        if (tx.to.toLowerCase() === USDC_BASE_ADDRESS.toLowerCase()) {
          txBroadcasted.push({ fn: 'erc20.transfer', data: tx.data });
          return keccak256(stringToHex(`bounty-tx-${txBroadcasted.length}`));
        }
        const decoded = decodeFunctionData({
          abi: CRYPTO_SLIP_VAULT_V32_ABI,
          data: tx.data,
        });
        txBroadcasted.push({ fn: decoded.functionName, data: tx.data });
        if (decoded.functionName === 'cashWithPermit') {
          const idStr = (decoded.args[0] as bigint).toString();
          const s = slips.get(idStr);
          if (s) s.status = 2; // CASHED
        } else if (decoded.functionName === 'refundSlip') {
          const idStr = (decoded.args[0] as bigint).toString();
          const s = slips.get(idStr);
          if (s) s.status = 3; // REVOKED
        }
        return keccak256(stringToHex(`bounty-tx-${txBroadcasted.length}`));
      },
    } as unknown as WalletClient;

    const customBatchExecutor = async (opts: ExecuteBatchPayoutOptions): Promise<BatchPayoutExecutionResult> => {
      const preparedSlips: PreparedPayoutSlip[] = opts.items.map((item, idx) => {
        const priv = deriveKey(`bounty-mint-${nextId.toString()}-${idx}`);
        const signerAddr = privateKeyToAccount(priv).address;
        const amtUnits = BigInt(item.amount);
        return {
          index: idx,
          asset: 'USDC',
          tokenAddress: USDC_BASE_ADDRESS,
          requestedAmountUnits: amtUnits,
          grossAmountUnits: amtUnits,
          expectedExitFeeUnits: (amtUnits * 50n) / 10_000n,
          guaranteedNetClaimUnits: amtUnits - (amtUnits * 50n) / 10_000n,
          humanAmount: 1,
          vault: 'v33',
          vaultAddress: CANONICAL_VAULT_V33_ADDRESS,
          creator: operatorAccount.address,
          mode: 'open',
          cancelLockedUntil: 0n,
          claimSigner: signerAddr,
          claimPrivateKey: priv,
          validAfter: 0n,
          validBefore: 1_900_000_000n,
          vaultCallData: '0x',
          vaultValue: 0n,
          vaultFunctionName: 'mintSlipERC20WithAuthorization',
          ...(item.recipientRef ? { recipientRef: item.recipientRef } : {}),
        };
      });
      const prepared: PreparedBatchPayout = {
        vault: 'v33',
        vaultAddress: CANONICAL_VAULT_V33_ADDRESS,
        creator: operatorAccount.address,
        transactions: [
          {
            to: CANONICAL_VAULT_V33_ADDRESS,
            value: 0n,
            data: '0x',
            strategy: 'multicall3_erc20',
            slipIndices: [0],
            totalUsdcUnits: preparedSlips[0]?.grossAmountUnits ?? 0n,
          },
        ],
        slips: preparedSlips,
        totalsByAsset: {
          USDC: preparedSlips[0]?.grossAmountUnits ?? 0n,
          cbBTC: 0n,
          ETH: 0n,
          NARA: 0n,
        },
      };
      opts.onBeforeBroadcast?.(prepared);

      const minted: MintedPayoutSlipRecord[] = preparedSlips.map((p) => {
        const slipId = nextId++;
        slips.set(slipId.toString(), {
          slipId,
          asset: USDC_BASE_ADDRESS,
          amount: p.grossAmountUnits,
          createdAt: 1_800_000_000,
          cancelLockedUntil: 0n,
          creator: operatorAccount.address,
          claimSigner: p.claimSigner,
          refundBeneficiary: operatorAccount.address,
          refundFeeRequired: false,
          nonce: 0n,
          status: 1,
        });
        const built = encodeSlipUrl({
          id: slipId.toString(),
          amount: 1,
          asset: 'USDC',
          vault: 'v33',
          mode: 'open',
          claimKey: p.claimPrivateKey!,
        });
        return {
          index: p.index,
          slipId: slipId.toString(),
          txHash: keccak256(stringToHex(`mint-${slipId.toString()}`)),
          blockNumber: 30_200_000,
          vault: 'v33',
          vaultAddress: CANONICAL_VAULT_V33_ADDRESS,
          creator: operatorAccount.address,
          asset: 'USDC',
          humanAmount: 1,
          grossAmountUnits: p.grossAmountUnits.toString(),
          guaranteedNetClaimUnits: p.guaranteedNetClaimUnits.toString(),
          mode: 'open',
          cancelLockedUntil: 0,
          claimSigner: p.claimSigner,
          payload: built.payload,
          url: built.webUrl,
          sovereignUrl: built.sovereignUrl,
          telegramUrl: built.telegramUrl,
        };
      });

      return {
        prepared,
        txHashes: [minted[0]!.txHash],
        mintedSlips: minted,
        csv: '',
        json: '[]',
      };
    };

    const stateFilePath = makeTempStateFile();
    const { server, pocketVault } = createCryptoSlipMcpServer({
      vaultConfig: {
        stateFilePath,
        operatorPrivateKey: operatorKey,
        beneficiaryAddress: beneficiaryAddr,
        publicClient,
        walletClient,
        customBatchExecutor,
        policy: new BoundedAgentPolicy({
          maxPerCallUsdMicro: 5_000_000n,
          maxDailyUsdMicro: 50_000_000n,
          maxSpendsPerMinute: 10,
        }),
      },
    });

    const client = new Client({ name: 's3b-mcp-test', version: '1.2.0' });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(st), client.connect(ct)]);

    try {
      const parseRes = (res: { content: Array<{ text?: string }> }) =>
        JSON.parse(res.content[0]?.text ?? '{}') as Record<string, unknown>;

      // 1. Create bounty via MCP tool: returns ONLY ?slipId=...&vault=v33, zero # secret!
      const createdRes = parseRes(
        (await client.callTool({
          name: 'cryptoslip_create_claim_bounty',
          arguments: {
            amount: '1.00',
            asset: 'USDC',
            taskRef: 'pr-314',
            reviewByUnix: 1_800_086_400,
            idempotencyKey: 'bounty-pr-314',
          },
        })) as { content: Array<{ text?: string }> },
      );

      expect(createdRes.status).toBe('open');
      expect(createdRes.verificationUrl).toBe(
        `https://slip.naraprotocol.io/?slipId=${String(createdRes.slipId)}&vault=v33`,
      );
      expect(JSON.stringify(createdRes)).not.toContain('#startapp=');
      expect(JSON.stringify(createdRes)).not.toContain('_k');

      // Replay with same idempotencyKey mints nothing again
      const replayedRes = parseRes(
        (await client.callTool({
          name: 'cryptoslip_create_claim_bounty',
          arguments: {
            amount: '1.00',
            asset: 'USDC',
            taskRef: 'pr-314',
            reviewByUnix: 1_800_086_400,
            idempotencyKey: 'bounty-pr-314',
          },
        })) as { content: Array<{ text?: string }> },
      );
      expect(replayedRes.replayed).toBe(true);
      expect(replayedRes.slipId).toBe(createdRes.slipId);

      // 2. pay_address settles bounty directly to workerAddr without exposing # secret in response
      const badCase = await pocketVault
        .settleClaimBounty({
          slipId: String(createdRes.slipId),
          action: 'pay_address',
          recipientAddress: '0x111111111111111111111111111111111111aBcD',
        })
        .catch((e: Error) => e);
      expect(badCase).toBeInstanceOf(Error);

      const paidRes = parseRes(
        (await client.callTool({
          name: 'cryptoslip_settle_claim_bounty',
          arguments: {
            slipId: String(createdRes.slipId),
            action: 'pay_address',
            recipientAddress: workerAddr,
          },
        })) as { content: Array<{ text?: string }> },
      );
      expect(paidRes.action, JSON.stringify(paidRes)).toBe('pay_address');
      expect(paidRes.status).toBe('settled');
      expect(paidRes.recipient).toBe(workerAddr);
      expect(JSON.stringify(paidRes)).not.toContain('_k');

      // 3. Second bounty -> release_link
      const bounty2 = await pocketVault.createClaimBounty({ amount: '1.00', asset: 'USDC', taskRef: 'dm-1' });
      const released = await pocketVault.settleClaimBounty({
        slipId: bounty2.slipId,
        action: 'release_link',
      });
      expect(released.action).toBe('release_link');
      expect(released.outboundSlipUrl).toContain('#startapp=slip_');

      // 4. Third bounty -> reclaim with BENEFICIARY_LOCKED enforcement & 0% refund
      const bounty3 = await pocketVault.createClaimBounty({ amount: '1.00', asset: 'USDC', taskRef: 'expired-1' });
      await expect(
        pocketVault.settleClaimBounty({
          slipId: bounty3.slipId,
          action: 'reclaim',
          to: workerAddr,
        }),
      ).rejects.toThrow(/BENEFICIARY_LOCKED/);

      const reclaimed = await pocketVault.settleClaimBounty({
        slipId: bounty3.slipId,
        action: 'reclaim',
      });
      expect(reclaimed.action).toBe('reclaim');
      expect(reclaimed.status).toBe('reclaimed');
      expect(reclaimed.feeUnits).toBe('0');
      expect(reclaimed.recipient).toBe(beneficiaryAddr);
      expect(txBroadcasted.map((t) => t.fn)).toContain('refundSlip');
      expect(txBroadcasted.map((t) => t.fn)).toContain('erc20.transfer');
      expect((await pocketVault.getStatus()).openBountiesCount).toBe(0);
    } finally {
      await client.close();
    }
  });

  it('cryptoslip_compound_referrals converts credits at 0% fee, skips auto-consolidate when disabled, and respects policy rate limits', async () => {
    const operatorKey = deriveKey('mcp-s3b-compound-op');
    const operatorAccount = privateKeyToAccount(operatorKey);
    const txHash = keccak256(stringToHex('mcp-s3b-compound-tx'));

    let nextCompoundedId = 7100n;
    const publicClient = {
      getBlock: async () => ({ timestamp: 1_800_000_000n, number: 30_300_000n }),
      getCode: async () => '0x',
      readContract: async (req: { functionName: string; args?: readonly unknown[] }) => {
        if (req.functionName === 'referralCredits') {
          const asset = String(req.args?.[1] ?? '').toLowerCase();
          if (asset === USDC_BASE_ADDRESS.toLowerCase()) return 3_000_000n;
          if (asset === NARA_BASE_ADDRESS.toLowerCase()) return 500n; // below 1e12 min
          return 0n;
        }
        throw new Error(`Unhandled readContract: ${req.functionName}`);
      },
      waitForTransactionReceipt: async () => {
        const id = nextCompoundedId++;
        const topics = encodeEventTopics({
          abi: CRYPTO_SLIP_VAULT_V32_ABI,
          eventName: 'ReferralClaimedAsSlip',
          args: {
            referrer: operatorAccount.address,
            asset: USDC_BASE_ADDRESS,
            slipId: id,
          },
        });
        return {
          status: 'success',
          transactionHash: txHash,
          blockNumber: 30_300_001n,
          logs: [
            {
              address: CANONICAL_VAULT_V33_ADDRESS,
              topics,
              data: encodeAbiParameters(parseAbiParameters('uint256'), [3_000_000n]),
            },
          ],
        };
      },
    } as unknown as PublicClient;

    let consolidateCalls = 0;
    const walletClient = {
      account: operatorAccount,
      chain: { id: 8453 },
      sendTransaction: async (tx: { data: Hex }) => {
        const decoded = decodeFunctionData({ abi: CRYPTO_SLIP_VAULT_V32_ABI, data: tx.data });
        if (decoded.functionName === 'rearrangeAndPayWithPermits') consolidateCalls += 1;
        return txHash;
      },
    } as unknown as WalletClient;

    const stateFilePath = makeTempStateFile();
    const vault = new PocketSlipVault({
      stateFilePath,
      operatorPrivateKey: operatorKey,
      disableAutoConsolidate: true,
      publicClient,
      walletClient,
      policy: new BoundedAgentPolicy({
        maxPerCallUsdMicro: 5_000_000n,
        maxDailyUsdMicro: 50_000_000n,
        maxSpendsPerMinute: 1,
      }),
    });

    // Seed 8 existing slips so consolidation WOULD trigger unless disableAutoConsolidate is true
    for (let i = 0; i < 8; i++) {
      const k = deriveKey(`compound-seed-${i}`);
      vault.registerTrackedSlip({
        slipId: String(7000 + i),
        vault: 'v33',
        asset: 'USDC',
        amountUnits: '500000',
        claimPrivateKey: k,
        claimSigner: privateKeyToAccount(k).address,
      });
    }

    const res = await vault.compoundReferrals({ assets: ['USDC', 'NARA'] });
    expect(res.autoConsolidateDisabled).toBe(true);
    expect(res.consolidatedByAsset.USDC).toBe(false);
    expect(consolidateCalls).toBe(0);
    expect(res.compoundedSlips).toHaveLength(1);
    expect(res.compoundedSlips[0]!.asset).toBe('USDC');
    expect(res.compoundedSlips[0]!.amountUnits).toBe('3000000');
    expect(res.skippedBelowMinimumByAsset).toEqual({ NARA: '500' });
    expect(res.activeSlipCount).toBe(9);
    expect(JSON.stringify(res)).not.toContain(operatorKey.slice(2));

    // Second immediate call hits BoundedAgentPolicy rate limit (maxSpendsPerMinute: 1)
    await expect(vault.compoundReferrals({ assets: ['USDC'] })).rejects.toThrow(/Rate limit exceeded/);
  });
});
