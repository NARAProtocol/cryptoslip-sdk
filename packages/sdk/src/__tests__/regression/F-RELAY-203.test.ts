// PoC for F-RELAY-203 (run sdk-mcp-2026-11-22). Runs from packages/sdk/src/__tests__/_poc/ (poc_run copies it there).
//
// Claim under test: with the default tollbooth configuration, the X-Slip paths (A: slip link, B: signed CashPermit
// JSON) release the paid content and a "paid" receipt as soon as the relay answers with a transaction hash.
// The hash is never checked on chain (middleware.ts:1182 runs the check only when verifySettledTxOnChain is set;
// path B, lines 1514-1548, has no check at all). The relay returns the hash even when the receipt is not a
// success (shared/relayCore.mjs:623-646).
//
// Set-up: the REAL default relay settler (createDefaultRelaySettler) talks to a fake relay through fetchFn
// (no network). The fake relay answers 200 { txHash }, as relayCash does at relayCore.mjs:646. The chain mock
// says that transaction REVERTED: status 'reverted', no logs, so no SlipCashed event and no USDC to the merchant.
// The secure behaviour: no paid content and no paid receipt for a reverted settlement.
// Keys are created at run time; no key is printed.

import { describe, expect, it } from 'vitest';
import { keccak256, stringToHex, type Hex } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';

import {
  NO_TAKE_BACK_LOCK,
  OFFGRID_PERMANENT_LOCK_UNTIL,
  SlipStatus,
  USDC_BASE_ADDRESS,
  ZERO_ADDRESS,
} from '../../constants.js';
import { encodeSlipUrl } from '../../link.js';
import { signCashPermit } from '../../permits.js';
import {
  X_CRYPTOSLIP_ERROR_HEADER,
  X_PAYMENT_RECEIPT_HEADER,
  X_SLIP_HEADER,
  withCryptoSlip,
  type TollboothPublicClient,
} from '../../middleware.js';

describe('F-RELAY-203 PoC', () => {
  it('F-RELAY-203: the tollbooth in its default configuration does not release paid content or a paid receipt when the relay returns a hash for a settlement transaction that reverted on chain', async () => {
    const merchant = privateKeyToAccount(generatePrivateKey());
    const creator = privateKeyToAccount(generatePrivateKey());
    const payerClaimKey = generatePrivateKey();
    const payerClaim = privateKeyToAccount(payerClaimKey);

    const minNet = 1_000_000n; // 1.00 USDC net asked by the merchant
    const slipGross = 1_500_000n; // 1.50 USDC in each slip
    const revertedTxHash = keccak256(stringToHex('F-RELAY-203-reverted-settlement'));

    // Chain view: both slips are active, No take-back, nonce 0, USDC, claim signer = the payer's claim key.
    let receiptLookups = 0;
    const publicClient: TollboothPublicClient = {
      readContract: async ({ functionName }) => {
        if (functionName === 'slips') {
          return [
            USDC_BASE_ADDRESS,
            slipGross,
            1_795_000_000n,
            NO_TAKE_BACK_LOCK,
            creator.address,
            payerClaim.address,
            SlipStatus.ACTIVE,
          ] as const;
        }
        if (functionName === 'nonces') return 0n;
        throw new Error(`unexpected readContract ${functionName}`);
      },
      getBlock: async () => ({ timestamp: 1_795_100_000n, number: 38_700_000n }),
      // The settlement transaction reverted: the payer's own cashWithPermit won the race.
      getTransactionReceipt: async ({ hash }) => {
        receiptLookups += 1;
        if (hash.toLowerCase() !== revertedTxHash.toLowerCase()) throw new Error('unknown tx');
        return { status: 'reverted', blockNumber: 38_700_001n, transactionHash: revertedTxHash, logs: [] };
      },
      getTransaction: async () => ({ to: ZERO_ADDRESS, value: 0n, input: '0x' as Hex }),
    };

    // Fake relay: like relayCash (relayCore.mjs:646) it answers with the hash whatever the receipt says.
    const relayCalls: string[] = [];
    const fetchFn = (async (url: string | URL | Request) => {
      relayCalls.push(String(url));
      return new Response(JSON.stringify({ txHash: revertedTxHash }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }) as typeof fetch;

    let contentServed = 0;
    // Default configuration: no settler, no verifySettledTxOnChain.
    const handler = withCryptoSlip(
      {
        merchantAddress: merchant.address,
        asset: 'USDC',
        minNetAmount: minNet,
        publicClient,
        relayUrls: ['https://relay.invalid'],
        fetchFn,
      },
      async () => {
        contentServed += 1;
        return Response.json({ ok: true, secret: 'paid content' });
      },
    );

    // Path A: open slip link carrying the claim key (slip #7101).
    const slipLink = encodeSlipUrl({
      id: '7101',
      amount: 1.5,
      asset: 'USDC',
      vault: 'v33',
      mode: 'open',
      claimKey: payerClaimKey,
      cancelLockedUntil: OFFGRID_PERMANENT_LOCK_UNTIL,
    });
    // Path B: pre-signed CashPermit JSON for slip #7102 to the merchant.
    const deadline = 1_795_100_000n + 900n;
    const permit = await signCashPermit(payerClaimKey, {
      slipId: 7102n,
      recipient: merchant.address,
      nonce: 0n,
      deadline,
      relayer: ZERO_ADDRESS,
      vault: 'v33',
    });
    const permitJson = JSON.stringify({
      kind: 'cash',
      vault: 'v33',
      slipId: '7102',
      recipient: merchant.address,
      relayer: ZERO_ADDRESS,
      deadline: deadline.toString(10),
      signature: permit.signature,
    });

    const outcomes: Array<{ path: string; contentReleased: boolean; paidReceiptIssued: boolean }> = [];
    const details: string[] = [];
    for (const [path, header] of [
      ['A (slip link, slip #7101)', slipLink.webUrl],
      ['B (signed CashPermit JSON, slip #7102)', permitJson],
    ] as const) {
      const before = contentServed;
      const resp = await handler(
        new Request('https://merchant.example/api/paid', { headers: { [X_SLIP_HEADER]: header } }),
      );
      const served = contentServed > before;
      const receiptHeader = resp.headers.get(X_PAYMENT_RECEIPT_HEADER);
      outcomes.push({
        path,
        contentReleased: served || resp.status === 200,
        paidReceiptIssued: Boolean(receiptHeader),
      });
      details.push(
        `path ${path}: HTTP ${resp.status}, content handler ran=${served}, ` +
          `error code=${resp.headers.get(X_CRYPTOSLIP_ERROR_HEADER) ?? 'none'}, ` +
          `X-Payment-Receipt present=${Boolean(receiptHeader)}`,
      );
    }

    const message =
      // Only a prefix of the hash: the secret guard refuses 64 hex characters in a row in any file (the log).
      `expected the tollbooth to refuse a settlement whose tx ${revertedTxHash.slice(0, 12)}... REVERTED ` +
      `(status 'reverted', 0 logs: no SlipCashed, 0 USDC of the asked ${minNet} net units reached merchant ` +
      `${merchant.address}; each slip still holds ${slipGross} units for the payer ${payerClaim.address}), ` +
      `but: ${details.join(' | ')}. Relay calls: ${relayCalls.length}. ` +
      `Receipt lookups on chain by the tollbooth: ${receiptLookups}.`;

    expect(outcomes, message).toEqual([
      { path: 'A (slip link, slip #7101)', contentReleased: false, paidReceiptIssued: false },
      { path: 'B (signed CashPermit JSON, slip #7102)', contentReleased: false, paidReceiptIssued: false },
    ]);
  });
});
