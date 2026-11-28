// PoC for F-RELAY-205 (run sdk-mcp-2026-11-22). Runs from packages/sdk/src/__tests__/_poc/ (poc_run copies it there).
//
// Claim under test: verifyPaymentReceiptOnChain (packages/sdk/src/receipts.ts:452) is stateless and returns no
// key that names the on-chain payment (result at receipts.ts:767-776). One SlipsRearrangedAndPaid event
// verifies for every id in consumedSlipIds, each with the full payment as gross (receipts.ts:703-716). The same
// transaction also verifies as a direct_transfer, because the direct check only sums Transfer logs to the
// recipient (receipts.ts:589-595, 609). expectedOrderId compares only with the orderId the submitter wrote into
// the bundle (receipts.ts:489).
//
// The test serves ONE mock transaction: the vault's SlipsRearrangedAndPaid(consumedSlipIds [11,12,13],
// merchant, paymentAmount 10.00 USDC) and the one USDC Transfer(vault -> merchant, net 9.95 USDC). It then
// verifies five receipt bundles built with the real createSignedPaymentReceipt, each with the checks a careful
// relying party passes (expectedRecipient, expectedAsset, minNetAmount, expectedOrderId):
//   combine_pay slip 11 (ord-11), combine_pay slip 12 (ord-12), combine_pay slip 13 (ord-13),
//   direct_transfer slip 0 (ord-direct), and combine_pay slip 11 again under a second order id (ord-11b).
// Secure behaviour: one on-chain payment is credited at most once. Either at most one of these receipts
// verifies, or every receipt that verifies carries the same payment key in its result (a field the baseline
// result does not have), so a relying party can deduplicate. The test passes unchanged with either correction.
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
import { USDC_BASE_ADDRESS, VAULTS, computeProtocolFeeCeiling } from '../../constants.js';
import {
  createSignedPaymentReceipt,
  verifyPaymentReceiptOnChain,
  type ReceiptSettlementType,
  type ReceiptVerificationPublicClient,
  type VerifyPaymentReceiptResult,
} from '../../receipts.js';

// Fields of VerifyPaymentReceiptResult at the baseline (receipts.ts:153-163). None of them names the payment.
const BASELINE_RESULT_FIELDS = new Set([
  'valid',
  'reason',
  'verifiedNetAmount',
  'verifiedGrossAmount',
  'verifiedFeeAmount',
  'blockNumber',
  'blockTimestamp',
  'issuerVerified',
  'builderCodePresent',
]);

describe('F-RELAY-205 PoC', () => {
  it('F-RELAY-205: one on-chain payment is credited at most once: several receipt bundles for the same transaction either fail or all carry the same payment key', async () => {
    // Test-only merchant address, generated at run time. No real key is used or printed.
    const merchant = privateKeyToAccount(generatePrivateKey()).address;
    const vault = VAULTS.v33.address;

    // Slip 11 holds 10.00 USDC, slips 12 and 13 hold 0.10 USDC each (the v33 minimum). Combined, they pay
    // 10.00 USDC to the merchant once; 0.20 USDC goes to change slip 14.
    const consumedSlipIds = [11n, 12n, 13n];
    const changeSlipId = 14n;
    const paymentAmount = 10_000_000n; // 10.00 USDC gross
    const changeAmount = 200_000n; // 0.20 USDC
    const fee = computeProtocolFeeCeiling(paymentAmount);
    const net = paymentAmount - fee; // what the merchant really received, once

    const blockNumber = 40_000_000;
    const blockTimestamp = 1_795_000_000;
    const txHash = keccak256(stringToHex('F-RELAY-205 one combine payment to the merchant'));

    const rearrangeLog = {
      address: vault,
      topics: encodeEventTopics({
        abi: CRYPTO_SLIP_VAULT_V32_ABI,
        eventName: 'SlipsRearrangedAndPaid',
        args: { changeSlipId, merchant },
      }) as Hex[],
      data: encodeAbiParameters(parseAbiParameters('uint256[], uint256, uint256'), [
        consumedSlipIds,
        paymentAmount,
        changeAmount,
      ]),
    };
    const usdcTransferLog = {
      address: USDC_BASE_ADDRESS,
      topics: encodeEventTopics({
        abi: ERC20_PERMIT_EIP3009_ABI,
        eventName: 'Transfer',
        args: { from: vault, to: merchant },
      }) as Hex[],
      data: encodeAbiParameters(parseAbiParameters('uint256'), [net]),
    };

    let receiptLookups = 0;
    const publicClient: ReceiptVerificationPublicClient = {
      getTransactionReceipt: async ({ hash }) => {
        receiptLookups += 1;
        if (hash.toLowerCase() !== txHash.toLowerCase()) throw new Error('unknown transaction in mock');
        return {
          status: 'success',
          blockNumber: BigInt(blockNumber),
          transactionHash: txHash,
          logs: [rearrangeLog, usdcTransferLog],
        };
      },
      getBlock: async () => ({ timestamp: BigInt(blockTimestamp) }),
    };

    const cases: Array<{ label: string; slipId: bigint; type: ReceiptSettlementType; orderId: string; gross: bigint }> = [
      { label: 'combine_pay slip 11', slipId: 11n, type: 'combine_pay', orderId: 'ord-11', gross: paymentAmount },
      { label: 'combine_pay slip 12', slipId: 12n, type: 'combine_pay', orderId: 'ord-12', gross: paymentAmount },
      { label: 'combine_pay slip 13', slipId: 13n, type: 'combine_pay', orderId: 'ord-13', gross: paymentAmount },
      { label: 'direct_transfer slip 0', slipId: 0n, type: 'direct_transfer', orderId: 'ord-direct', gross: net },
      { label: 'combine_pay slip 11, second order', slipId: 11n, type: 'combine_pay', orderId: 'ord-11b', gross: paymentAmount },
    ];

    const valid: Array<{ label: string; result: VerifyPaymentReceiptResult }> = [];
    const lines: string[] = [];
    for (const c of cases) {
      const bundle = await createSignedPaymentReceipt({
        vault: 'v33',
        slipId: c.slipId,
        txHash,
        blockNumber,
        blockTimestamp,
        settlementType: c.type,
        asset: 'USDC',
        grossAmount: c.gross,
        netAmount: net,
        recipient: merchant,
        orderId: c.orderId,
        issuedAt: '2026-11-23T00:00:00.000Z',
      });
      const result = await verifyPaymentReceiptOnChain(publicClient, bundle, {
        expectedRecipient: merchant,
        expectedAsset: 'USDC',
        minNetAmount: net,
        expectedOrderId: c.orderId,
      });
      if (result.valid) valid.push({ label: c.label, result });
      lines.push(
        `${c.label} (order ${c.orderId}): ${result.valid ? 'VALID' : 'refused'}` +
          (result.valid
            ? ` (verifiedGross ${result.verifiedGrossAmount}, verifiedNet ${result.verifiedNetAmount} atomic USDC)`
            : ` (${result.reason})`),
      );
    }

    // A payment key is a result field the baseline does not have, present on every valid result with one value.
    const sharedPaymentKeys: string[] = [];
    if (valid.length > 1) {
      const candidate = Object.keys(valid[0]!.result).filter((k) => !BASELINE_RESULT_FIELDS.has(k));
      for (const k of candidate) {
        const first = (valid[0]!.result as unknown as Record<string, unknown>)[k];
        if (first === undefined || first === null || first === '') continue;
        const same = valid.every(
          (v) => String((v.result as unknown as Record<string, unknown>)[k]) === String(first),
        );
        if (same) sharedPaymentKeys.push(k);
      }
    }
    // Valid receipts that share one payment key count as one credit; otherwise each valid receipt is a credit.
    const distinctCredits = sharedPaymentKeys.length > 0 ? 1 : valid.length;

    const report =
      // The hash is shortened on purpose: the run's secret guard refuses 64 hex characters in a row in a log.
      `one SlipsRearrangedAndPaid payment of ${paymentAmount} atomic USDC gross (fee ${fee}, net ${net} paid once ` +
      `by vault ${vault} to merchant ${merchant}, tx ${txHash.slice(0, 10)}...${txHash.slice(-6)}, ` +
      `consumedSlipIds [${consumedSlipIds.join(',')}]) verified as ${valid.length} of ${cases.length} receipts, ` +
      `credited net total ${BigInt(valid.length) * net} atomic USDC; shared payment key fields: ` +
      `[${sharedPaymentKeys.join(',')}]; transaction lookups by the verifier: ${receiptLookups}; ` +
      `expected at most 1 distinct credit.\n  ` +
      lines.join('\n  ');

    expect(distinctCredits, report).toBeLessThanOrEqual(1);
  });
});
