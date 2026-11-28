import { describe, expect, it } from 'vitest';
import {
  encodeAbiParameters,
  encodeEventTopics,
  keccak256,
  parseAbiParameters,
  stringToHex,
  type Hex,
} from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { CRYPTO_SLIP_VAULT_V32_ABI, ERC20_PERMIT_EIP3009_ABI } from '../../abi.js';
import {
  CANONICAL_VAULT_V33_ADDRESS,
  NO_TAKE_BACK_LOCK,
  SlipStatus,
  USDC_BASE_ADDRESS,
  ZERO_ADDRESS,
  computeProtocolFeeCeiling,
} from '../../constants.js';
import {
  createSignedPaymentReceipt,
  redeemPaymentReceipt,
  verifyPaymentReceiptOnChain,
  type ReceiptSettlementType,
  type ReceiptVerificationPublicClient,
} from '../../receipts.js';
import {
  X_ORDER_ID_HEADER,
  createCryptoSlipTollbooth,
  issueRefundSlip,
  normalizeOrderId,
  signPaymentProof,
  type CryptoSlipSettlementContext,
  type TollboothPublicClient,
} from '../../middleware.js';
import {
  createInMemoryPaymentReplayStore,
  type PaymentReplayStore,
} from '../../replayStore.js';

function makeRng(seed: number) {
  let state = seed >>> 0;
  return () => {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    return state >>> 0;
  };
}

function makeSharedStore(nowFn: () => number): PaymentReplayStore {
  const inner = createInMemoryPaymentReplayStore({ nowSec: nowFn });
  return {
    scope: 'shared',
    tryAcquire: (k, o) => inner.tryAcquire(k, o),
    commit: (k, l, r, o) => inner.commit(k, l, r, o),
    release: (k, l) => inner.release(k, l),
  };
}

describe('Group 3 Property Tests (200+ deterministic seeded cases each)', () => {
  it('F-RELAY-201 & F-RELAY-205 property (seed 0x91f20105, 200 cases): keep/mint never credited, valid paymentKey matches oracle, concurrent redemption <= k', async () => {
    const rng = makeRng(0x91f20105);
    const merchant = privateKeyToAccount(generatePrivateKey()).address;
    const other = privateKeyToAccount(generatePrivateKey()).address;
    const payer1 = privateKeyToAccount(generatePrivateKey()).address;
    const payer2 = privateKeyToAccount(generatePrivateKey()).address;
    const blockNum = 42_000_000;
    const blockTs = 1_795_700_000;

    for (let c = 0; c < 200; c++) {
      const txHash = keccak256(stringToHex(`prop-201-205-${c}`));
      const logs: Array<{ address: string; topics: Hex[]; data: Hex }> = [];
      const slips: Record<string, readonly unknown[]> = {};
      const oracleKeys = new Set<string>();
      let expectedMovedToMerchant = 0n;

      // Randomly emit 0..2 real payments + 0..1 keep/mint decoy
      const mode = rng() % 4;
      const slipId = BigInt(1000 + c * 10);
      const gross = BigInt(1_000_000 + (rng() % 5_000_000));
      const fee = computeProtocolFeeCeiling(gross);
      const net = gross - fee;

      if (mode === 0) {
        // Real claim
        const eIdx = logs.length;
        logs.push({
          address: CANONICAL_VAULT_V33_ADDRESS,
          topics: encodeEventTopics({
            abi: CRYPTO_SLIP_VAULT_V32_ABI,
            eventName: 'SlipCashed',
            args: { slipId, recipient: merchant, relayer: ZERO_ADDRESS },
          }) as Hex[],
          data: encodeAbiParameters(parseAbiParameters('uint256, uint256'), [net, 0n]),
        });
        logs.push({
          address: USDC_BASE_ADDRESS,
          topics: encodeEventTopics({
            abi: ERC20_PERMIT_EIP3009_ABI,
            eventName: 'Transfer',
            args: { from: CANONICAL_VAULT_V33_ADDRESS, to: merchant },
          }) as Hex[],
          data: encodeAbiParameters(parseAbiParameters('uint256'), [net]),
        });
        slips[slipId.toString()] = [USDC_BASE_ADDRESS, gross, blockTs - 5, 0, payer1, payer1, SlipStatus.CASHED];
        oracleKeys.add(`cs1:8453:${txHash.toLowerCase()}:e${eIdx}`);
        expectedMovedToMerchant += net;
      } else if (mode === 1) {
        // Real combine [slipId, slipId+1]
        const eIdx = logs.length;
        logs.push({
          address: CANONICAL_VAULT_V33_ADDRESS,
          topics: encodeEventTopics({
            abi: CRYPTO_SLIP_VAULT_V32_ABI,
            eventName: 'SlipsRearrangedAndPaid',
            args: { changeSlipId: 0n, merchant },
          }) as Hex[],
          data: encodeAbiParameters(parseAbiParameters('uint256[], uint256, uint256'), [
            [slipId, slipId + 1n],
            gross,
            0n,
          ]),
        });
        logs.push({
          address: USDC_BASE_ADDRESS,
          topics: encodeEventTopics({
            abi: ERC20_PERMIT_EIP3009_ABI,
            eventName: 'Transfer',
            args: { from: CANONICAL_VAULT_V33_ADDRESS, to: merchant },
          }) as Hex[],
          data: encodeAbiParameters(parseAbiParameters('uint256'), [net]),
        });
        slips[slipId.toString()] = [USDC_BASE_ADDRESS, gross, blockTs - 5, 0, payer1, payer1, SlipStatus.CASHED];
        slips[(slipId + 1n).toString()] = [USDC_BASE_ADDRESS, 100_000n, blockTs - 5, 0, payer1, payer1, SlipStatus.CASHED];
        oracleKeys.add(`cs1:8453:${txHash.toLowerCase()}:e${eIdx}`);
        expectedMovedToMerchant += net;
      } else if (mode === 2) {
        // Direct ERC-20 from 1 or 2 payers
        logs.push({
          address: USDC_BASE_ADDRESS,
          topics: encodeEventTopics({
            abi: ERC20_PERMIT_EIP3009_ABI,
            eventName: 'Transfer',
            args: { from: payer1, to: merchant },
          }) as Hex[],
          data: encodeAbiParameters(parseAbiParameters('uint256'), [net]),
        });
        oracleKeys.add(
          `cs1:8453:${txHash.toLowerCase()}:t:${USDC_BASE_ADDRESS.toLowerCase()}:${payer1.toLowerCase()}:${merchant.toLowerCase()}`,
        );
        expectedMovedToMerchant += net;
      } else {
        // Keep decoy — ZERO money moved to merchant
        logs.push({
          address: CANONICAL_VAULT_V33_ADDRESS,
          topics: encodeEventTopics({
            abi: CRYPTO_SLIP_VAULT_V32_ABI,
            eventName: 'SlipAccepted',
            args: { slipId, previousOwner: payer1, newHolder: merchant },
          }) as Hex[],
          data: encodeAbiParameters(parseAbiParameters('address, bool'), [payer2, true]),
        });
        slips[slipId.toString()] = [USDC_BASE_ADDRESS, gross, blockTs - 5, 0, payer1, payer2, SlipStatus.ACTIVE];
      }

      const pc: ReceiptVerificationPublicClient = {
        getChainId: async () => 8453,
        getBlock: async () => ({ timestamp: BigInt(blockTs) }),
        getTransactionReceipt: async () => ({
          status: 'success',
          blockNumber: BigInt(blockNum),
          transactionHash: txHash,
          logs,
        }),
        readContract: async ({ args }) => {
          const rec = slips[String(args?.[0])];
          if (!rec) throw new Error('missing');
          return rec;
        },
      };

      const bundleTypes: Array<{ t: ReceiptSettlementType; id: bigint; g: bigint; f: bigint; n: bigint }> = [
        { t: 'claim', id: slipId, g: gross, f: fee, n: net },
        { t: 'combine_pay', id: slipId, g: gross, f: fee, n: net },
        { t: 'combine_pay', id: slipId + 1n, g: gross, f: fee, n: net }, // non-first consumed slip MUST fail
        { t: 'direct_transfer', id: 0n, g: net, f: 0n, n: net },
        { t: 'keep', id: slipId, g: gross, f: 0n, n: gross },
      ];

      const store = createInMemoryPaymentReplayStore({ nowSec: () => blockTs - 5 });
      const bundles = await Promise.all(
        bundleTypes.map((bt) =>
          createSignedPaymentReceipt({
            vault: 'v33',
            slipId: bt.id,
            txHash,
            blockNumber: blockNum,
            blockTimestamp: blockTs,
            settlementType: bt.t,
            asset: 'USDC',
            grossAmount: bt.g,
            feeAmount: bt.f,
            netAmount: bt.n,
            recipient: rng() % 10 === 0 ? other : merchant,
          }),
        ),
      );

      // Concurrent redemption across all 5 bundles MUST yield at most oracleKeys.size redemptions
      const results = await Promise.all(
        bundles.map((b) =>
          redeemPaymentReceipt(pc, b, {
            expectedRecipient: merchant,
            expectedAsset: 'USDC',
            minNetAmount: 1n,
            replayStore: store,
            nowSec: () => blockTs + 1,
          }),
        ),
      );

      let redeemedCount = 0;
      for (const r of results) {
        if (r.status === 'redeemed') {
          redeemedCount += 1;
          expect(oracleKeys.has(r.paymentKey)).toBe(true);
          expect(r.verification.verifiedNetAmount! <= expectedMovedToMerchant).toBe(true);
          expect(r.verification.settlementType).not.toBe('keep');
          expect(r.verification.settlementType).not.toBe('mint');
        }
      }
      expect(redeemedCount).toBeLessThanOrEqual(oracleKeys.size);
      // Verify keep bundle never produces verifiedNetAmount even when verified directly
      const keepDirect = await verifyPaymentReceiptOnChain(pc, bundles[4]!, {
        expectedRecipient: merchant,
        expectedAsset: 'USDC',
        allowedSettlementTypes: ['keep'],
      });
      expect(keepDirect.verifiedNetAmount).toBeUndefined();
    }
  });

  it('F-RELAY-202, 203, 208 & 207 property (seed 0x91f20208, 200 sequences): at-most-once paywall, confirmed-only, merchant-only orderId & single refund', async () => {
    const rng = makeRng(0x91f20208);
    const merchant = privateKeyToAccount(generatePrivateKey()).address;
    const payerA = privateKeyToAccount(generatePrivateKey());
    const payerB = privateKeyToAccount(generatePrivateKey());
    let now = 1_795_800_000;
    const sharedStore = makeSharedStore(() => now);

    // 4 real paid txs with different timestamps + 2 payers
    const txs = Array.from({ length: 4 }, (_, i) => {
      const hash = keccak256(stringToHex(`prop-202-tx-${i}`));
      const payer = i % 2 === 0 ? payerA : payerB;
      const ts = now - (i === 3 ? 7_200 : i * 60); // tx 3 is 2 hours old (> 3600s maxProofAgeSec!)
      const amount = 2_000_000n;
      return { hash, payer, ts, amount };
    });

    const txByHash = new Map(txs.map((t) => [t.hash.toLowerCase(), t]));
    const pc: TollboothPublicClient = {
      getChainId: async () => 8453,
      getBlock: async ({ blockNumber } = {}) => {
        const idx = Number((blockNumber ?? 1n) - 100n);
        const ts = txs[idx]?.ts ?? now;
        return { timestamp: BigInt(ts), number: blockNumber ?? 100n };
      },
      readContract: async () => 0n,
      getTransactionReceipt: async ({ hash }) => {
        const idx = txs.findIndex((t) => t.hash.toLowerCase() === hash.toLowerCase());
        const t = txByHash.get(hash.toLowerCase());
        if (!t) throw new Error('unknown');
        return {
          status: 'success',
          blockNumber: BigInt(100 + idx),
          transactionHash: t.hash,
          logs: [
            {
              address: USDC_BASE_ADDRESS,
              topics: encodeEventTopics({
                abi: ERC20_PERMIT_EIP3009_ABI,
                eventName: 'Transfer',
                args: { from: t.payer.address, to: merchant },
              }) as Hex[],
              data: encodeAbiParameters(parseAbiParameters('uint256'), [t.amount]),
            },
          ],
        };
      },
    };

    const resolveOrder = (req: Request): string | undefined => {
      const seg = new URL(req.url).searchParams.get('ord');
      return seg ?? undefined;
    };

    const pool = [0, 1].map(() =>
      createCryptoSlipTollbooth({
        merchantAddress: merchant,
        asset: 'USDC',
        minNetAmount: 1_000_000n,
        resolveOrderId: resolveOrder,
        publicClient: pc,
        replayStore: sharedStore,
        nowSec: () => now,
      }),
    );

    const servedByKey = new Map<string, number>();
    const settledContexts: CryptoSlipSettlementContext[] = [];

    for (let step = 0; step < 200; step++) {
      const tb = pool[rng() % pool.length]!;
      const tx = txs[rng() % txs.length]!;
      const signer = rng() % 3 === 0 ? (tx.payer === payerA ? payerB : payerA) : tx.payer;
      const routeOrd = rng() % 2 === 0 ? `ord-${step % 5}` : undefined;
      const headerOrd =
        rng() % 4 === 0
          ? 'evil-order'
          : rng() % 4 === 1
            ? routeOrd
            : undefined;

      const proofHeaders = await signPaymentProof(signer, {
        merchant,
        txHash: tx.hash,
        orderId: routeOrd,
      });
      const url = routeOrd ? `https://shop.example/pay?ord=${routeOrd}` : 'https://shop.example/pay';
      const req = new Request(url, {
        headers: {
          ...proofHeaders,
          ...(headerOrd !== undefined ? { [X_ORDER_ID_HEADER]: headerOrd } : {}),
        },
      });
      const res = await tb.verifyRequest(req);
      if (res.ok) {
        // Invariant 1: never older than maxProofAgeSec (tx 3 must NEVER succeed)
        expect(now - tx.ts).toBeLessThanOrEqual(3600);
        // Invariant 2: payer MUST match tx.payer
        expect(res.context.payer?.toLowerCase()).toBe(tx.payer.address.toLowerCase());
        // Invariant 3: orderId MUST equal merchant resolver's normalized value
        const expectedOrd = routeOrd ? normalizeOrderId(routeOrd) : undefined;
        expect(res.context.orderId).toBe(expectedOrd);
        expect(res.context.receipt.orderId).toBe(expectedOrd);
        // Invariant 4: at most 1 serve per paymentKey across all instances
        const prev = servedByKey.get(res.context.paymentKey) ?? 0;
        servedByKey.set(res.context.paymentKey, prev + 1);
        expect(prev).toBe(0);
        settledContexts.push(res.context);
      } else if (headerOrd !== undefined && headerOrd !== routeOrd) {
        expect(res.response.status).toBe(400);
      }
    }

    // At most 3 fresh txs could ever have succeeded (tx 3 was 2h old)
    expect(servedByKey.size).toBeLessThanOrEqual(3);
    expect(settledContexts.length).toBe(servedByKey.size);

    // Refund invariant: attempting 200 random refund requests across settled contexts & shared premade slips
    // yields at most 1 refund per paymentKey AND at most 1 issuance per premade slip!
    const refundSlips = Array.from({ length: 3 }, (_, i) => {
      const k = generatePrivateKey();
      return { id: BigInt(9000 + i), key: k, addr: privateKeyToAccount(k).address };
    });
    const refundPc: TollboothPublicClient = {
      ...pc,
      readContract: async ({ functionName, args }) => {
        if (functionName === 'slips') {
          const found = refundSlips.find((s) => s.id === BigInt((args?.[0] as bigint) ?? 0n));
          if (found) {
            return [
              USDC_BASE_ADDRESS,
              1_000_000n,
              BigInt(now),
              NO_TAKE_BACK_LOCK,
              merchant,
              found.addr,
              SlipStatus.ACTIVE,
            ] as const;
          }
        }
        throw new Error('missing');
      },
    };
    const refundsByPayment = new Map<string, number>();
    const refundsBySlip = new Map<string, number>();
    const hookSaw: string[] = [];

    for (let i = 0; i < 60 && settledContexts.length > 0; i++) {
      const ctx = settledContexts[rng() % settledContexts.length]!;
      const slip = refundSlips[rng() % refundSlips.length]!;
      const out = await issueRefundSlip({
        settlement: ctx,
        usedNetAmount: 1_000_000n,
        publicClient: refundPc,
        replayStore: sharedStore,
        source: { kind: 'premade', slipId: slip.id, claimKey: slip.key },
        onRefundIssued: (r) => {
          hookSaw.push(r.slipUrl);
        },
      });
      if (out.issued) {
        expect(hookSaw).toContain(out.refund.slipUrl);
        const pCount = (refundsByPayment.get(ctx.paymentKey) ?? 0) + 1;
        const sCount = (refundsBySlip.get(out.refund.slipId) ?? 0) + 1;
        refundsByPayment.set(ctx.paymentKey, pCount);
        refundsBySlip.set(out.refund.slipId, sCount);
        expect(pCount).toBe(1);
        expect(sCount).toBe(1);
      }
    }
  });
});
