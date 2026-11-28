// PoC for F-RELAY-208 (run sdk-mcp-2026-11-22). Runs from packages/sdk/src/__tests__/_poc/ (poc_run copies it there).
//
// Claim under test: verifyRequest (packages/sdk/src/middleware.ts:604) prices the request with the merchant's
// resolveMinNetAmount(request) (middleware.ts:605-607) and then names the order with
//   const orderId = extracted.orderId ?? config.resolveOrderId?.(request);   (middleware.ts:609)
// where extracted.orderId is the payer's X-Order-Id header (middleware.ts:362). The payer's header wins over the
// merchant's own resolveOrderId. That id goes into the receipt (middleware.ts:913 on this path, Path C) and into
// context.orderId (middleware.ts:951), so the merchant's handler and its receipt signer see an order that was
// never priced.
//
// The test sets up a merchant whose price AND order id both come from the URL path: /orders/cheap-order costs
// 1.00 USDC, /orders/expensive-order costs 50.00 USDC. A mock public client serves two 1.00 USDC transfers to
// the merchant. Control: the expensive order paid with 1.00 USDC is refused. Attack: the payer asks for
// /orders/cheap-order, pays 1.00 USDC, and sends X-Order-Id: expensive-order.
// Secure behaviour: the order the paywall records (context and signed receipt) is the order it priced, or the
// request is refused. The test passes with either correction (ignore the conflicting header, or refuse it).
import { describe, expect, it } from 'vitest';
import { encodeAbiParameters, encodeEventTopics, keccak256, parseAbiParameters, stringToHex, type Hex } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { ERC20_PERMIT_EIP3009_ABI } from '../../abi.js';
import { USDC_BASE_ADDRESS } from '../../constants.js';
import {
  X_ORDER_ID_HEADER,
  X_PAYMENT_TX_HEADER,
  createCryptoSlipTollbooth,
  type TollboothPublicClient,
} from '../../middleware.js';

describe('F-RELAY-208 PoC', () => {
  it('F-RELAY-208: when the merchant names the order with resolveOrderId, the paywall records the order it priced or refuses the request', async () => {
    // Test-only addresses and keys, generated at run time. No key is printed.
    const merchant = privateKeyToAccount(generatePrivateKey()).address;
    const payer = privateKeyToAccount(generatePrivateKey()).address;
    const receiptSigner = privateKeyToAccount(generatePrivateKey()); // the merchant's receipt signer

    const prices: Record<string, bigint> = {
      'cheap-order': 1_000_000n, // 1.00 USDC
      'expensive-order': 50_000_000n, // 50.00 USDC
    };
    const orderFromPath = (request: Request): string | undefined =>
      new URL(request.url).pathname.split('/').filter(Boolean).pop();

    const paid = 1_000_000n; // each payment below is 1.00 USDC to the merchant
    const nowSec = Math.floor(Date.now() / 1000);
    const blockNumber = 40_000_000n;
    const topics = encodeEventTopics({
      abi: ERC20_PERMIT_EIP3009_ABI,
      eventName: 'Transfer',
      args: { from: payer, to: merchant },
    }) as Hex[];
    const data = encodeAbiParameters(parseAbiParameters('uint256'), [paid]);
    const publicClient: TollboothPublicClient = {
      readContract: async () => 0n,
      getBlock: async () => ({ timestamp: BigInt(nowSec), number: blockNumber }),
      getTransactionReceipt: async ({ hash }: { hash: Hex }) => ({
        status: 'success',
        blockNumber,
        transactionHash: hash,
        logs: [{ address: USDC_BASE_ADDRESS, topics, data }],
      }),
    } as unknown as TollboothPublicClient;

    const tollbooth = createCryptoSlipTollbooth({
      merchantAddress: merchant,
      asset: 'USDC',
      minNetAmount: 1_000_000n,
      resolveMinNetAmount: (request) => prices[orderFromPath(request) ?? ''] ?? 1_000_000_000n,
      resolveOrderId: orderFromPath,
      publicClient,
      receiptSigner,
    });

    // Control: the expensive order, paid with 1.00 USDC and no header, is refused. Pricing by path works.
    const controlTx = keccak256(stringToHex('F-RELAY-208 control: 1.00 USDC for the expensive order'));
    const control = await tollbooth.verifyRequest(
      new Request('https://merchant.example/orders/expensive-order', {
        headers: { [X_PAYMENT_TX_HEADER]: controlTx },
      }),
    );
    expect(control.ok, 'control: 1.00 USDC must not buy /orders/expensive-order').toBe(false);

    // Attack: price the cheap order, name the expensive one in X-Order-Id.
    const attackTx = keccak256(stringToHex('F-RELAY-208 attack: 1.00 USDC for the cheap order'));
    const attack = await tollbooth.verifyRequest(
      new Request('https://merchant.example/orders/cheap-order', {
        headers: { [X_PAYMENT_TX_HEADER]: attackTx, [X_ORDER_ID_HEADER]: 'expensive-order' },
      }),
    );

    const pricedOrder = orderFromPath(new Request('https://merchant.example/orders/cheap-order'))!;
    const recorded = attack.ok
      ? { context: attack.context.orderId, receipt: attack.context.receipt.orderId }
      : { context: pricedOrder, receipt: pricedOrder }; // a refusal records nothing: secure
    const report = attack.ok
      ? `payer ${payer} paid ${attack.context.netAmount} atomic USDC to merchant ${merchant}; ` +
        `priced as '${pricedOrder}' (minNetAmountRequired ${attack.context.minNetAmountRequired}, ` +
        `the price of 'expensive-order' is ${prices['expensive-order']}); ` +
        `context.orderId '${attack.context.orderId}', receipt.orderId '${attack.context.receipt.orderId}', ` +
        `receipt.orderDigest ${attack.context.receipt.orderDigest?.slice(0, 10)}... ` +
        `(keccak of 'expensive-order' ${keccak256(stringToHex('expensive-order')).slice(0, 10)}...), ` +
        `receipt signed by ${receiptSigner.address}: ${attack.context.receipt.signature ? 'yes' : 'no'}`
      : `attack refused with HTTP ${attack.response.status}`;

    expect(recorded, report).toEqual({ context: pricedOrder, receipt: pricedOrder });
  });
});
