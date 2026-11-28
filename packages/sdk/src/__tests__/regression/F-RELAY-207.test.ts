// PoC for F-RELAY-207 (run sdk-mcp-2026-11-22). Runs from packages/sdk/src/__tests__/_poc/ (poc_run copies it there).
//
// Claim under test: the README recipe for the paywall (packages/sdk/README.md:136-176, section 3) calls
// attachRefundSlipHeader (packages/sdk/src/middleware.ts:1804) inside the paid handler with one constant
// refundSlipUrl. The helper takes the link as given (middleware.ts:1827), only checks that it parses and says
// No take-back (middleware.ts:1867-1873), and then writes it into X-Payment-Refund-Slip with
// X-Payment-Refund-Amount = refundDelta (middleware.ts:1875-1877). It keeps no state and reads nothing on chain,
// so every paying caller gets the same claim key, and the amount it promises is not compared with the slip.
//
// The test follows the README: withCryptoSlip as Hono middleware (minNetAmount 0.25 USDC, requireNoTakeBack),
// and a handler that calls attachRefundSlipHeader with paidNetAmount = settlement.netAmount,
// usedNetAmount = 0.10 USDC and one pre-minted refund slip link worth 1.00 USDC. Two different payers pay
// (1.00 USDC and 5.00 USDC) with X-Payment-Tx proofs that a mock public client serves.
// Secure behaviour: one refund slip claim key goes to at most one paying caller, and no caller is promised a
// refund larger than the slip link it is handed. A per-answer mint, a one-time-use store, or an on-chain read
// of the slip before the header is set each make this hold; the test does not depend on which one.
import { describe, expect, it } from 'vitest';
import { encodeAbiParameters, encodeEventTopics, keccak256, parseAbiParameters, stringToHex, type Hex } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { ERC20_PERMIT_EIP3009_ABI } from '../../abi.js';
import { USDC_BASE_ADDRESS } from '../../constants.js';
import { encodeSlipUrl, parseSlipUrl } from '../../link.js';
import {
  X_PAYMENT_REFUND_AMOUNT_HEADER,
  X_PAYMENT_REFUND_SLIP_HEADER,
  X_PAYMENT_TX_HEADER,
  attachRefundSlipHeader,
  withCryptoSlip,
  type CryptoSlipSettlementContext,
  type TollboothPublicClient,
} from '../../middleware.js';

describe('F-RELAY-207 PoC', () => {
  it('F-RELAY-207: one refund slip claim key reaches at most one paying caller, and no caller is promised more than the slip it is handed', async () => {
    // Test-only addresses and keys, generated at run time. No key is printed.
    const merchant = privateKeyToAccount(generatePrivateKey()).address;
    const payerA = privateKeyToAccount(generatePrivateKey()).address;
    const payerB = privateKeyToAccount(generatePrivateKey()).address;

    // Two real-looking payments to the merchant: payer A sends 1.00 USDC, payer B sends 5.00 USDC.
    const txA = keccak256(stringToHex('F-RELAY-207 payer A pays 1.00 USDC'));
    const txB = keccak256(stringToHex('F-RELAY-207 payer B pays 5.00 USDC'));
    const payments = new Map<string, { from: `0x${string}`; value: bigint }>([
      [txA.toLowerCase(), { from: payerA, value: 1_000_000n }],
      [txB.toLowerCase(), { from: payerB, value: 5_000_000n }],
    ]);
    const nowSec = Math.floor(Date.now() / 1000);
    const blockNumber = 40_000_000n;

    const publicClient: TollboothPublicClient = {
      readContract: async () => 0n,
      getBlock: async () => ({ timestamp: BigInt(nowSec), number: blockNumber }),
      getTransactionReceipt: async ({ hash }: { hash: Hex }) => {
        const p = payments.get(hash.toLowerCase());
        if (!p) throw new Error('unknown tx in mock');
        const topics = encodeEventTopics({
          abi: ERC20_PERMIT_EIP3009_ABI,
          eventName: 'Transfer',
          args: { from: p.from, to: merchant },
        }) as Hex[];
        return {
          status: 'success',
          blockNumber,
          transactionHash: hash,
          logs: [
            {
              address: USDC_BASE_ADDRESS,
              topics,
              data: encodeAbiParameters(parseAbiParameters('uint256'), [p.value]),
            },
          ],
        };
      },
    } as unknown as TollboothPublicClient;

    // The merchant's one pre-minted refund slip, as the README's '<YOUR_SLIP_URL>' placeholder asks for:
    // slip 4242 holding 1.00 USDC, open claim key, No take-back.
    const refundSlipId = 4242n;
    const refundSlipHolds = 1_000_000n; // atomic USDC
    const refundSlipUrl = encodeSlipUrl({
      id: refundSlipId,
      amount: 1,
      asset: 'USDC',
      vault: 'v33',
      mode: 'open',
      claimKey: generatePrivateKey(),
      cancelLockedUntil: 9_999_999_999n,
    }).webUrl;

    // README section 3, as written (packages/sdk/README.md:146-175).
    const middleware = withCryptoSlip({
      publicClient,
      merchantAddress: merchant,
      asset: 'USDC',
      minNetAmount: 250_000n,
      requireNoTakeBack: true,
      merchantLabel: 'Inference API',
    });
    const helperOutcomes: string[] = [];
    const handler = async (settlement: CryptoSlipSettlementContext): Promise<Response> => {
      const response = Response.json({
        ok: true,
        settledNet: settlement.receipt.netAmount,
        txHash: settlement.receipt.txHash,
        output: 'Verified completion result',
      });
      try {
        return await attachRefundSlipHeader(response, {
          paidNetAmount: settlement.netAmount,
          usedNetAmount: 100_000n,
          refundSlipUrl,
        });
      } catch (err) {
        // A refusal by the helper means no claim key left the server for this answer.
        helperOutcomes.push(`helper refused: ${err instanceof Error ? err.message.slice(0, 120) : 'error'}`);
        return response;
      }
    };

    // A minimal Hono context: the middleware sets 'cryptoSlip', the route handler reads it.
    const callPaidRoute = async (txHash: Hex): Promise<Response> => {
      const vars = new Map<string, unknown>();
      const c: { req: { raw: Request }; res?: Response; set: (k: string, v: unknown) => void } = {
        req: {
          raw: new Request('https://merchant.example/v1/completions', {
            method: 'POST',
            headers: { [X_PAYMENT_TX_HEADER]: txHash },
          }),
        },
        set: (k, v) => {
          vars.set(k, v);
        },
      };
      const early = await middleware(c, async () => {
        c.res = await handler(vars.get('cryptoSlip') as CryptoSlipSettlementContext);
      });
      if (early instanceof Response) return early;
      if (!c.res) throw new Error('route produced no response');
      return c.res;
    };

    const callers = [
      { name: 'payer A', address: payerA, tx: txA },
      { name: 'payer B', address: payerB, tx: txB },
    ];
    const holdersByClaimAddress = new Map<string, string[]>();
    const overPromised: string[] = [];
    const lines: string[] = [];
    for (const caller of callers) {
      const res = await callPaidRoute(caller.tx);
      const link = res.headers.get(X_PAYMENT_REFUND_SLIP_HEADER);
      const promised = res.headers.get(X_PAYMENT_REFUND_AMOUNT_HEADER);
      if (res.status !== 200) {
        lines.push(`${caller.name} (${caller.address}): HTTP ${res.status}, not paid through`);
        continue;
      }
      if (!link) {
        lines.push(`${caller.name} (${caller.address}): paid, no refund link handed out`);
        continue;
      }
      const parsed = parseSlipUrl(link);
      // The claim key itself is never printed: only the address it controls and the slip id.
      const claimAddress = parsed?.claimAddress ?? 'unparsed';
      const linkAmount = parsed ? BigInt(Math.round(parsed.amount * 1_000_000)) : 0n;
      const promisedAmount = promised ? BigInt(promised) : 0n;
      holdersByClaimAddress.set(claimAddress, [...(holdersByClaimAddress.get(claimAddress) ?? []), caller.name]);
      if (promisedAmount > linkAmount) {
        overPromised.push(`${caller.name}: promised ${promisedAmount} atomic USDC, link holds ${linkAmount}`);
      }
      lines.push(
        `${caller.name} (${caller.address}): paid, handed claim key of slip ${parsed?.id ?? '?'} ` +
          `(claim address ${claimAddress}, link amount ${linkAmount} atomic USDC), ` +
          `X-Payment-Refund-Amount ${promisedAmount}`,
      );
    }

    const maxHolders = Math.max(0, ...[...holdersByClaimAddress.values()].map((h) => h.length));
    const report =
      `merchant ${merchant}, one refund slip ${refundSlipId} holding ${refundSlipHolds} atomic USDC (No take-back).\n  ` +
      lines.join('\n  ') +
      (helperOutcomes.length ? `\n  ${helperOutcomes.join('\n  ')}` : '') +
      `\n  most callers holding one claim key: ${maxHolders} (expected at most 1)` +
      `\n  callers promised more than their link holds: ${overPromised.length ? overPromised.join('; ') : 'none'}`;

    expect(maxHolders, report).toBeLessThanOrEqual(1);
    expect(overPromised, report).toEqual([]);
  });
});
