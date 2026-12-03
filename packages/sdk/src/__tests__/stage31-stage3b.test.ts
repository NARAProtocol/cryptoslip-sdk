import { describe, expect, it } from 'vitest';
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
  bindPartnerReferrer,
  claimReferralAsSlip,
  claimSlip,
  CRYPTO_SLIP_VAULT_V32_ABI,
  encodeSlipUrl,
  NARA_BASE_ADDRESS,
  REFERRAL_BIND_MINIMUMS_V33,
  RelayGatewayClient,
  USDC_BASE_ADDRESS,
  vaultAddress,
  ZERO_ADDRESS,
  type UserOpCall,
} from '../index.js';

const testKey = (label: string): Hex => keccak256(stringToHex(label));

describe('Stage 3.B SDK: kept-slip referral bind, bindPartnerReferrer & claimReferralAsSlip', () => {
  it('claimSlip attaches 130B ReferralConsent on kept slips (refundFeeRequired: true) and still enforces suppressReferrer/creator!=recipient', async () => {
    const creatorKey = testKey('s3b-creator');
    const keptSignerKey = testKey('s3b-kept-signer');
    const recipientKey = testKey('s3b-recipient');
    const creatorAddr = privateKeyToAccount(creatorKey).address;
    const keptSignerAddr = privateKeyToAccount(keptSignerKey).address;
    const recipientAddr = privateKeyToAccount(recipientKey).address;

    const publicClient = {
      getBlock: async () => ({ timestamp: 1_800_000_000n, number: 30_000_000n }),
      readContract: async (req: { functionName: string }) => {
        if (req.functionName === 'paused') return false;
        if (req.functionName === 'nonces') return 1n;
        if (req.functionName === 'slips') {
          return [
            USDC_BASE_ADDRESS,
            500_000n,
            1_799_999_000,
            0,
            creatorAddr,
            keptSignerAddr,
            1, // ACTIVE
          ] as const;
        }
        if (req.functionName === 'refundBeneficiary') return creatorAddr;
        if (req.functionName === 'refundFeeRequired') return true;
        throw new Error(`Unhandled readContract: ${req.functionName}`);
      },
      waitForTransactionReceipt: async ({ hash }: { hash: Hex }) => ({
        status: 'success',
        transactionHash: hash,
        blockNumber: 30_000_001n,
        logs: [],
      }),
    } as unknown as PublicClient;

    let capturedSigLen = 0;
    const txHash = keccak256(stringToHex('s3b-kept-claim-tx'));
    const res = await claimSlip({
      publicClient,
      slipId: '777',
      vault: 'v33',
      claimSigner: keptSignerKey,
      recipient: recipientAddr,
      recipientSigner: recipientKey,
      directBroadcast: async (call: UserOpCall) => {
        const decoded = decodeFunctionData({
          abi: CRYPTO_SLIP_VAULT_V32_ABI,
          data: call.data,
        });
        expect(decoded.functionName).toBe('cashWithPermit');
        const sig = decoded.args[4] as Hex;
        capturedSigLen = (sig.length - 2) / 2;
        return txHash;
      },
    });

    expect(res.attachedReferralConsent).toBe(true);
    expect(capturedSigLen).toBe(130);
    expect(res.txHash).toBe(txHash);

    // suppressReferrer still omits 130B consent even when refundFeeRequired is true
    let suppressedSigLen = 0;
    const suppressed = await claimSlip({
      publicClient,
      slipId: '777',
      vault: 'v33',
      claimSigner: keptSignerKey,
      recipient: recipientAddr,
      recipientSigner: recipientKey,
      suppressReferrer: true,
      directBroadcast: async (call: UserOpCall) => {
        const decoded = decodeFunctionData({
          abi: CRYPTO_SLIP_VAULT_V32_ABI,
          data: call.data,
        });
        suppressedSigLen = ((decoded.args[4] as Hex).length - 2) / 2;
        return txHash;
      },
    });
    expect(suppressed.attachedReferralConsent).toBe(false);
    expect(suppressedSigLen).toBe(65);

    // creator === recipient never binds referral
    let selfSigLen = 0;
    const selfClaim = await claimSlip({
      publicClient,
      slipId: '777',
      vault: 'v33',
      claimSigner: keptSignerKey,
      recipient: creatorAddr,
      recipientSigner: creatorKey,
      directBroadcast: async (call: UserOpCall) => {
        const decoded = decodeFunctionData({
          abi: CRYPTO_SLIP_VAULT_V32_ABI,
          data: call.data,
        });
        selfSigLen = ((decoded.args[4] as Hex).length - 2) / 2;
        return txHash;
      },
    });
    expect(selfClaim.attachedReferralConsent).toBe(false);
    expect(selfSigLen).toBe(65);
  });

  it('bindPartnerReferrer performs 0-gas no-op if bound, binds 0.000001 NARA (1e12) v33 partner slip, and skips invalid slips non-fatally without secrets', async () => {
    const partnerKey = testKey('s3b-partner-creator');
    const slipKey = testKey('s3b-partner-000001-nara-key');
    const operatorKey = testKey('s3b-bot-operator');
    const otherReferrer = privateKeyToAccount(testKey('s3b-existing-referrer')).address;
    const partnerAddr = privateKeyToAccount(partnerKey).address;
    const slipSignerAddr = privateKeyToAccount(slipKey).address;
    const operatorAddr = privateKeyToAccount(operatorKey).address;

    const partnerLink = encodeSlipUrl({
      id: '9001',
      amount: 0.000001,
      asset: 'NARA',
      vault: 'v33',
      mode: 'open',
      claimKey: slipKey,
    }).webUrl;

    let currentReferrer: Address = otherReferrer;
    let slipStatus = 1; // ACTIVE
    let readContractCalls = 0;
    let directCalls = 0;

    const publicClient = {
      getBlock: async () => ({ timestamp: 1_800_000_000n, number: 30_000_100n }),
      readContract: async (req: { functionName: string; args?: readonly unknown[] }) => {
        readContractCalls += 1;
        if (req.functionName === 'referrerOf') return currentReferrer;
        if (req.functionName === 'paused') return false;
        if (req.functionName === 'nonces') return 0n;
        if (req.functionName === 'slips') {
          return [
            NARA_BASE_ADDRESS,
            REFERRAL_BIND_MINIMUMS_V33.NARA, // 1_000_000_000_000n = 0.000001 NARA
            1_800_000_000,
            0,
            partnerAddr,
            slipSignerAddr,
            slipStatus,
          ] as const;
        }
        if (req.functionName === 'refundBeneficiary') return partnerAddr;
        if (req.functionName === 'refundFeeRequired') return false;
        throw new Error(`Unhandled readContract: ${req.functionName}`);
      },
      waitForTransactionReceipt: async ({ hash }: { hash: Hex }) => ({
        status: 'success',
        transactionHash: hash,
        blockNumber: 30_000_101n,
        logs: [],
      }),
    } as unknown as PublicClient;

    // 1. Already bound -> 0-gas no-op (reads referrerOf only, zero broadcasts)
    const noopRes = await bindPartnerReferrer({
      publicClient,
      partnerSlipUrl: partnerLink,
      operatorPrivateKey: operatorKey,
      directBroadcast: async () => {
        directCalls += 1;
        return testKey('should-not-run');
      },
    });
    expect(noopRes.status).toBe('already_bound');
    expect(noopRes.bound).toBe(true);
    expect(noopRes.zeroGasNoOp).toBe(true);
    expect(noopRes.referrer).toBe(otherReferrer);
    expect(readContractCalls).toBe(1);
    expect(directCalls).toBe(0);

    // 2. Unbound operator + 0.000001 NARA (1e12) slip -> gasless relay / 130B consent bind
    currentReferrer = ZERO_ADDRESS;
    let relayPayloadSig = '';
    const relayTxHash = keccak256(stringToHex('s3b-partner-bind-tx'));
    const relayFetch: typeof fetch = async (_url, init) => {
      const body = JSON.parse(String(init?.body ?? '{}')) as { signature?: string };
      relayPayloadSig = body.signature ?? '';
      return new Response(JSON.stringify({ ok: true, txHash: relayTxHash }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    };
    const relayClient = new RelayGatewayClient({
      gatewayUrls: ['https://relay.example.invalid'],
      fetchFn: relayFetch,
    });

    const boundRes = await bindPartnerReferrer({
      publicClient,
      partnerSlipUrl: partnerLink,
      operatorPrivateKey: operatorKey,
      relayClient,
    });
    expect(boundRes.status).toBe('bound');
    expect(boundRes.bound).toBe(true);
    expect(boundRes.zeroGasNoOp).toBe(false);
    expect(boundRes.referrer).toBe(partnerAddr);
    expect(boundRes.operatorAddress).toBe(operatorAddr);
    expect(boundRes.txHash).toBe(relayTxHash);
    expect((relayPayloadSig.length - 2) / 2).toBe(130);

    // 3. Spent / inactive partner slip -> non-fatal skipped with zero leaked secret
    slipStatus = 2; // CASHED
    const spentRes = await bindPartnerReferrer({
      publicClient,
      partnerSlipUrl: partnerLink,
      operatorPrivateKey: operatorKey,
    });
    expect(spentRes.status).toBe('skipped');
    expect(spentRes.bound).toBe(false);
    expect(spentRes.reason).toBeDefined();
    expect(spentRes.reason).not.toContain(slipKey.slice(2));
    expect(spentRes.reason).not.toContain(operatorKey.slice(2));

    // 4. Malformed URL -> non-fatal skipped with zero secret leakage
    const badRes = await bindPartnerReferrer({
      publicClient,
      partnerSlipUrl: 'not-a-valid-slip-link',
      operatorPrivateKey: operatorKey,
    });
    expect(badRes.status).toBe('skipped');
    expect(badRes.bound).toBe(false);
    expect(badRes.zeroGasNoOp).toBe(true);
  });

  it('claimReferralAsSlip compounds eligible multi-asset referralCredits at 0% fee, skips sub-minimum dust, invokes onBeforeBroadcast before send, and decodes ReferralClaimedAsSlip', async () => {
    const operatorKey = testKey('s3b-compound-op');
    const operatorAccount = privateKeyToAccount(operatorKey);
    const v33Addr = vaultAddress('v33');
    const txHash = keccak256(stringToHex('s3b-compound-batch-tx'));

    const credits: Record<string, bigint> = {
      [USDC_BASE_ADDRESS.toLowerCase()]: 2_500_000n, // $2.50 >= 100_000n
      [NARA_BASE_ADDRESS.toLowerCase()]: 5_000_000_000_000_000_000n, // 5 NARA >= 1e12
      [ZERO_ADDRESS.toLowerCase()]: 500n, // ETH native dust < 1e12 -> skipped
    };

    const callOrder: string[] = [];
    const sentDatas: Hex[] = [];
    const decodedSigners: Record<string, Address> = {};

    const walletClient = {
      account: operatorAccount,
      chain: { id: 8453 },
      sendTransaction: async (tx: { to: Address; data: Hex }) => {
        callOrder.push('sendTransaction');
        sentDatas.push(tx.data);
        const decoded = decodeFunctionData({
          abi: CRYPTO_SLIP_VAULT_V32_ABI,
          data: tx.data,
        });
        expect(decoded.functionName).toBe('claimReferralAsSlip');
        const assetArg = (decoded.args[0] as Address).toLowerCase();
        decodedSigners[assetArg] = decoded.args[1] as Address;
        return txHash;
      },
    } as unknown as WalletClient;

    const usdcTopics = encodeEventTopics({
      abi: CRYPTO_SLIP_VAULT_V32_ABI,
      eventName: 'ReferralClaimedAsSlip',
      args: {
        referrer: operatorAccount.address,
        asset: USDC_BASE_ADDRESS,
        slipId: 8801n,
      },
    });
    const naraTopics = encodeEventTopics({
      abi: CRYPTO_SLIP_VAULT_V32_ABI,
      eventName: 'ReferralClaimedAsSlip',
      args: {
        referrer: operatorAccount.address,
        asset: NARA_BASE_ADDRESS,
        slipId: 8802n,
      },
    });

    const publicClient = {
      getCode: async () => '0x',
      readContract: async (req: { functionName: string; args?: readonly unknown[] }) => {
        if (req.functionName === 'referralCredits') {
          const asset = String(req.args?.[1] ?? '').toLowerCase();
          return credits[asset] ?? 0n;
        }
        throw new Error(`Unhandled readContract: ${req.functionName}`);
      },
      waitForTransactionReceipt: async () => ({
        status: 'success',
        transactionHash: txHash,
        blockNumber: 30_000_200n,
        logs: [
          {
            address: v33Addr,
            topics: usdcTopics,
            data: encodeAbiParameters(parseAbiParameters('uint256'), [2_500_000n]),
          },
          {
            address: v33Addr,
            topics: naraTopics,
            data: encodeAbiParameters(parseAbiParameters('uint256'), [5_000_000_000_000_000_000n]),
          },
        ],
      }),
    } as unknown as PublicClient;

    let beforeBroadcastCount = 0;
    const res = await claimReferralAsSlip({
      publicClient,
      walletClient,
      vault: 'v33',
      assets: ['USDC', 'NARA', 'ETH'],
      onBeforeBroadcast: (prepared) => {
        callOrder.push('onBeforeBroadcast');
        beforeBroadcastCount = prepared.length;
      },
    });

    expect(callOrder[0]).toBe('onBeforeBroadcast');
    expect(beforeBroadcastCount).toBe(2);
    expect(sentDatas).toHaveLength(2);
    expect(res.skippedBelowMinimumByAsset).toEqual({ ETH: 500n });
    expect(res.createdSlips).toHaveLength(2);
    expect(res.createdSlips.map((s) => ({ slipId: s.slipId, asset: s.asset, amount: s.amount }))).toEqual([
      { slipId: 8801n, asset: 'USDC', amount: 2_500_000n },
      { slipId: 8802n, asset: 'NARA', amount: 5_000_000_000_000_000_000n },
    ]);
    for (const s of res.createdSlips) {
      expect(privateKeyToAccount(s.claimPrivateKey).address).toBe(s.claimSigner);
    }
    expect(decodedSigners[USDC_BASE_ADDRESS.toLowerCase()]).toBe(res.createdSlips[0]!.claimSigner);
    expect(decodedSigners[NARA_BASE_ADDRESS.toLowerCase()]).toBe(res.createdSlips[1]!.claimSigner);
  });
});
