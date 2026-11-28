// PoC for F-RELAY-202 (run sdk-mcp-2026-11-22). Runs from packages/sdk/src/__tests__/_poc/ (poc_run copies it there).
//
// Claim under test: a transaction-hash payment proof (X-Payment-Tx, Path C of verifyRequest,
// packages/sdk/src/middleware.ts:626) is guarded against replay only by the in-process SlipReplayGuard
// (middleware.ts:95-176, default instance at middleware.ts:478-479). That guard is lost on a restart or on a
// second instance, and it evicts its oldest entry when full (middleware.ts:155-158). Nothing limits the age of
// the transaction (no check on blockTs at middleware.ts:678, none in verifyPaymentReceiptOnChain).
//
// The test builds one tollbooth config whose public client is a mock that serves one old USDC Transfer to the
// merchant (a plain direct_transfer, 30 days old). It then presents the SAME hash three times:
//   1. to tollbooth instance A,
//   2. to tollbooth instance B, built from the same config (a restart, a second serverless instance),
//   3. to instance A again after 64 other payments filled its settled cache (eviction).
// Secure behaviour: one payment unlocks at most one request. Either a shared or durable replay store, or a
// maximum proof age, makes this hold. The test passes unchanged with either correction.
import { describe, expect, it } from 'vitest';
import { encodeAbiParameters, encodeEventTopics, keccak256, parseAbiParameters, stringToHex, type Hex } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { ERC20_PERMIT_EIP3009_ABI } from '../../abi.js';
import { USDC_BASE_ADDRESS } from '../../constants.js';
import {
  X_PAYMENT_TX_HEADER,
  createCryptoSlipTollbooth,
  type CryptoSlipTollboothConfig,
  type TollboothPublicClient,
} from '../../middleware.js';

describe('F-RELAY-202 PoC', () => {
  it('F-RELAY-202: one on-chain payment unlocks at most one request, even across a restart, a second tollbooth instance or a full replay cache', async () => {
    // Test-only addresses, generated at run time. No real key is used or printed.
    const merchant = privateKeyToAccount(generatePrivateKey()).address;
    const victimPayer = privateKeyToAccount(generatePrivateKey()).address;

    const minNetAmount = 1_000_000n; // 1.00 USDC
    const paidAmount = 1_000_000n; // the payer sent exactly 1.00 USDC to the merchant, once
    const nowSec = Math.floor(Date.now() / 1000);
    const oldBlockTs = nowSec - 30 * 86_400; // the payment is 30 days old
    const oldBlockNumber = 30_000_000n;

    // One USDC Transfer(victimPayer -> merchant, 1.00 USDC) log, reused for every mock receipt.
    const transferTopics = encodeEventTopics({
      abi: ERC20_PERMIT_EIP3009_ABI,
      eventName: 'Transfer',
      args: { from: victimPayer, to: merchant },
    }) as Hex[];
    const transferData = encodeAbiParameters(parseAbiParameters('uint256'), [paidAmount]);

    const publicClient: TollboothPublicClient = {
      readContract: async () => 0n,
      getBlock: async () => ({ timestamp: BigInt(oldBlockTs), number: oldBlockNumber }),
      getTransactionReceipt: async ({ hash }: { hash: Hex }) => ({
        status: 'success',
        blockNumber: oldBlockNumber,
        transactionHash: hash,
        logs: [{ address: USDC_BASE_ADDRESS, topics: transferTopics, data: transferData }],
      }),
    } as unknown as TollboothPublicClient;

    // One config, as a merchant would deploy it. No replayGuard passed: the SDK default is used.
    const config: CryptoSlipTollboothConfig = {
      merchantAddress: merchant,
      asset: 'USDC',
      minNetAmount,
      publicClient,
      maxSettledCacheEntries: 64, // the floor the SDK allows (middleware.ts:101); the default is 10,000
    };

    // The one real payment that an attacker read on a block explorer.
    const paymentTx = keccak256(stringToHex('F-RELAY-202 one payment to the merchant'));
    const presentProof = (tollbooth: ReturnType<typeof createCryptoSlipTollbooth>, txHash: Hex) =>
      tollbooth.verifyRequest(
        new Request('https://merchant.example/api/paid', { headers: { [X_PAYMENT_TX_HEADER]: txHash } }),
      );

    const outcomes: string[] = [];
    const record = (label: string, r: Awaited<ReturnType<typeof presentProof>>) => {
      if (r.ok) {
        outcomes.push(
          `${label}: UNLOCKED (net ${r.context.netAmount} atomic USDC, type ${r.context.receipt.settlementType}, ` +
            `blockTimestamp ${r.context.receipt.blockTimestamp}, proof age ${nowSec - r.context.receipt.blockTimestamp} s)`,
        );
      } else {
        outcomes.push(`${label}: refused (${r.response.status} ${r.response.headers.get('X-CryptoSlip-Error')})`);
      }
      return r.ok;
    };

    // 1. Instance A sees the hash.
    const instanceA = createCryptoSlipTollbooth(config);
    let unlocks = 0;
    if (record('instance A, first use', await presentProof(instanceA, paymentTx))) unlocks += 1;

    // 2. Instance B: same config, fresh process (restart or a second serverless instance).
    const instanceB = createCryptoSlipTollbooth(config);
    if (record('instance B (restart), same hash', await presentProof(instanceB, paymentTx))) unlocks += 1;

    // 3. Instance A after 64 other payments filled its settled cache.
    let fillerUnlocked = 0;
    for (let i = 0; i < 64; i += 1) {
      const filler = await presentProof(instanceA, keccak256(stringToHex(`F-RELAY-202 filler payment ${i}`)));
      if (filler.ok) fillerUnlocked += 1;
    }
    outcomes.push(`instance A: ${fillerUnlocked} of 64 other payments accepted in between`);
    if (record('instance A after cache eviction, same hash', await presentProof(instanceA, paymentTx))) unlocks += 1;

    const report =
      // The hash is shortened on purpose: the run's secret guard refuses 64 hex characters in a row in a log.
      `one payment of ${paidAmount} atomic USDC (tx ${paymentTx.slice(0, 10)}...${paymentTx.slice(-6)}, 30 days old) ` +
      `to merchant ${merchant} ` +
      `unlocked ${unlocks} requests; expected at most 1.\n  ` +
      outcomes.join('\n  ');
    expect(unlocks, report).toBeLessThanOrEqual(1);
  });
});
