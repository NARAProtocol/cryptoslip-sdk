import { describe, expect, it } from 'vitest';
import {
  encodeAbiParameters,
  encodeEventTopics,
  keccak256,
  parseAbiParameters,
  stringToHex,
  type Address,
  type Hex,
} from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import {
  CRYPTO_SLIP_TRADE_ROUTER_V32_ABI,
  CRYPTO_SLIP_VAULT_V32_ABI,
  ERC20_PERMIT_EIP3009_ABI,
} from '../../abi.js';
import {
  CANONICAL_TRADE_ROUTER_V33_ADDRESS,
  CANONICAL_VAULT_V33_ADDRESS,
  CBBTC_BASE_ADDRESS,
  NATIVE_ETH_ADDRESS,
  NO_TAKE_BACK_LOCK,
  SlipStatus,
  USDC_BASE_ADDRESS,
  ZERO_ADDRESS,
  computeProtocolFeeCeiling,
} from '../../constants.js';
import {
  ReceiptExportError,
  ReceiptIssueError,
  computeOrderDigest,
  createSignedPaymentReceipt,
  formatReceiptCsvRow,
  formatReceiptsCsv,
  issueVerifiedPaymentReceipt,
  redeemPaymentReceipt,
  renderPrintableReceiptHtml,
  verifyPaymentReceiptOnChain,
  type PaymentReceiptBundleV1,
  type ReceiptVerificationPublicClient,
} from '../../receipts.js';
import { createInMemoryPaymentReplayStore } from '../../replayStore.js';

function makeReceiptMocks(params: {
  txHash: Hex;
  blockNumber: number;
  blockTimestamp: number;
  logs: Array<{ address: string; topics: Hex[]; data: Hex }>;
  slips?: Record<string, readonly unknown[]>;
  tx?: { from?: Address; to?: Address | null; value?: bigint; input?: Hex };
  chainId?: number;
  headBlock?: number;
}): ReceiptVerificationPublicClient {
  return {
    getChainId: async () => params.chainId ?? 8453,
    getBlockNumber: async () => BigInt(params.headBlock ?? params.blockNumber + 5),
    getBlock: async () => ({ timestamp: BigInt(params.blockTimestamp) }),
    getTransactionReceipt: async () => ({
      status: 'success',
      blockNumber: BigInt(params.blockNumber),
      transactionHash: params.txHash,
      logs: params.logs,
    }),
    getTransaction: async () => params.tx ?? { to: ZERO_ADDRESS, value: 0n, input: '0x' as Hex },
    readContract: async ({ functionName, args }) => {
      if (functionName === 'slips') {
        const rec = params.slips?.[String(args?.[0])];
        if (rec) return rec;
      }
      throw new Error(`mock: missing slips(${String(args?.[0])})`);
    },
  };
}

describe('Group 3 L1 — Receipts routes (F-RELAY-201, F-RELAY-205, A1–A11)', () => {
  const merchant = privateKeyToAccount(generatePrivateKey()).address;
  const payerA = privateKeyToAccount(generatePrivateKey()).address;
  const payerB = privateKeyToAccount(generatePrivateKey()).address;
  const issuer = privateKeyToAccount(generatePrivateKey());
  const blockNum = 41_000_000;
  const blockTs = 1_795_500_000;

  it('A1–A3: validates options, malformed bundles, client completeness, chainId, block/timestamp/age/confirmations, and scrubs RPC URLs', async () => {
    const txHash = keccak256(stringToHex('l1-a1-a3-tx'));
    const validBundle = await createSignedPaymentReceipt({
      vault: 'v33',
      slipId: '10',
      txHash,
      blockNumber: blockNum,
      blockTimestamp: blockTs,
      settlementType: 'claim',
      asset: 'USDC',
      grossAmount: '1000000',
      feeAmount: '5000',
      netAmount: '995000',
      recipient: merchant,
      orderId: 'ord-1',
      signer: issuer,
    });

    const dummyClient = makeReceiptMocks({ txHash, blockNumber: blockNum, blockTimestamp: blockTs, logs: [] });

    // A1.1 missing expectedRecipient
    expect((await verifyPaymentReceiptOnChain(dummyClient, validBundle, {})).code).toBe(
      'EXPECTED_RECIPIENT_REQUIRED',
    );
    // A1.2 minNetAmount <= 0 or without expectedAsset
    expect(
      (await verifyPaymentReceiptOnChain(dummyClient, validBundle, {
        expectedRecipient: merchant,
        expectedAsset: 'USDC',
        minNetAmount: 0n,
      })).code,
    ).toBe('MIN_AMOUNT_INVALID');
    expect(
      (await verifyPaymentReceiptOnChain(dummyClient, validBundle, {
        expectedRecipient: merchant,
        minNetAmount: 100_000n,
      })).code,
    ).toBe('MIN_AMOUNT_NEEDS_ASSET');
    // A1.3 requireIssuerSignature or expectedOrderId without expectedIssuer
    expect(
      (await verifyPaymentReceiptOnChain(dummyClient, validBundle, {
        expectedRecipient: merchant,
        requireIssuerSignature: true,
      })).code,
    ).toBe('ISSUER_NOT_PINNED');
    expect(
      (await verifyPaymentReceiptOnChain(dummyClient, validBundle, {
        expectedRecipient: merchant,
        expectedOrderId: 'ord-1',
      })).code,
    ).toBe('ISSUER_NOT_PINNED');

    // A2.1 malformed bundle never throws
    for (const bad of [null, undefined, 42, 'bad', {}, { ...validBundle, blockNumber: -1 }]) {
      const r = await verifyPaymentReceiptOnChain(dummyClient, bad as unknown as PaymentReceiptBundleV1, {
        expectedRecipient: merchant,
      });
      expect(r.valid).toBe(false);
      expect(r.code).toBe('BUNDLE_INVALID');
    }

    // A2.4 orderDigest without orderId
    const orphanDigest = { ...validBundle, orderId: undefined, orderDigest: computeOrderDigest('x') };
    expect(
      (await verifyPaymentReceiptOnChain(dummyClient, orphanDigest, { expectedRecipient: merchant })).code,
    ).toBe('ORDER_FIELDS_INVALID');

    // A2.5 direct_transfer with slipId !== '0' or fee !== '0'
    const badDirect = { ...validBundle, settlementType: 'direct_transfer' as const };
    expect(
      (await verifyPaymentReceiptOnChain(dummyClient, badDirect, { expectedRecipient: merchant })).code,
    ).toBe('DIRECT_FIELDS_INVALID');

    // A2.6 missing getChainId or readContract -> CLIENT_INCOMPLETE
    const partialClient: ReceiptVerificationPublicClient = {
      getTransactionReceipt: async () => ({ status: 'success', blockNumber: BigInt(blockNum), logs: [] }),
      getBlock: async () => ({ timestamp: BigInt(blockTs) }),
    };
    expect(
      (await verifyPaymentReceiptOnChain(partialClient, validBundle, { expectedRecipient: merchant })).code,
    ).toBe('CLIENT_INCOMPLETE');

    // A3.1 wrong chain
    const wrongChainClient = makeReceiptMocks({
      txHash,
      blockNumber: blockNum,
      blockTimestamp: blockTs,
      logs: [],
      chainId: 1,
    });
    expect(
      (await verifyPaymentReceiptOnChain(wrongChainClient, validBundle, { expectedRecipient: merchant })).code,
    ).toBe('WRONG_CHAIN');

    // A3.3 block unavailable (no Date.now fallback)
    const noBlockClient: ReceiptVerificationPublicClient = {
      ...dummyClient,
      getBlock: async () => {
        throw new Error('https://secret-rpc-key.example/v2/abc123 failed');
      },
    };
    const noBlockRes = await verifyPaymentReceiptOnChain(noBlockClient, validBundle, {
      expectedRecipient: merchant,
    });
    expect(noBlockRes.code).toBe('BLOCK_UNAVAILABLE');
    expect(noBlockRes.reason).not.toContain('secret-rpc-key');

    // A3.4 age + future block timestamp
    const oldRes = await verifyPaymentReceiptOnChain(dummyClient, validBundle, {
      expectedRecipient: merchant,
      maxAgeSec: 60,
      nowSec: () => blockTs + 120,
    });
    expect(oldRes.code).toBe('PROOF_TOO_OLD');
    const futureRes = await verifyPaymentReceiptOnChain(dummyClient, validBundle, {
      expectedRecipient: merchant,
      nowSec: () => blockTs - 300,
    });
    expect(futureRes.code).toBe('TIMESTAMP_MISMATCH');

    // A3.5 confirmation depth
    const shallowClient = makeReceiptMocks({
      txHash,
      blockNumber: blockNum,
      blockTimestamp: blockTs,
      logs: [],
      headBlock: blockNum + 1,
    });
    expect(
      (await verifyPaymentReceiptOnChain(shallowClient, validBundle, {
        expectedRecipient: merchant,
        minConfirmations: 3,
      })).code,
    ).toBe('NOT_CONFIRMED');

    // F-CLIENT-231 receipts half: RPC error message URL never leaks in reason
    const leakyClient: ReceiptVerificationPublicClient = {
      ...dummyClient,
      getTransactionReceipt: async () => {
        throw new Error('HTTP 500 from https://eth-base.alchemy.example/v2/TOP_SECRET_API_KEY');
      },
    };
    const rpcRes = await verifyPaymentReceiptOnChain(leakyClient, validBundle, {
      expectedRecipient: merchant,
    });
    expect(rpcRes.code).toBe('RPC_ERROR');
    expect(rpcRes.reason).not.toContain('TOP_SECRET_API_KEY');
    expect(rpcRes.reason).not.toContain('alchemy');
  });

  it('A4–A8: verifies claim, combine_pay (first slip only), swap_pay (inAsset check), direct_transfer (vault exclusion + ambiguous payer + ETH tx.from), and keep/mint opt-in isPayment:false', async () => {
    const gross = 10_000_000n;
    const fee = computeProtocolFeeCeiling(gross);
    const net = gross - fee;

    // 1. claim with wrong gross/fee refused (AMOUNT_MISMATCH); right gross/fee verified with canonical paymentKey
    const claimTx = keccak256(stringToHex('l1-claim-tx'));
    const claimLogs = [
      {
        address: CANONICAL_VAULT_V33_ADDRESS,
        topics: encodeEventTopics({
          abi: CRYPTO_SLIP_VAULT_V32_ABI,
          eventName: 'SlipCashed',
          args: { slipId: 101n, recipient: merchant, relayer: ZERO_ADDRESS },
        }) as Hex[],
        data: encodeAbiParameters(parseAbiParameters('uint256, uint256'), [net, 0n]),
      },
      {
        address: USDC_BASE_ADDRESS,
        topics: encodeEventTopics({
          abi: ERC20_PERMIT_EIP3009_ABI,
          eventName: 'Transfer',
          args: { from: CANONICAL_VAULT_V33_ADDRESS, to: merchant },
        }) as Hex[],
        data: encodeAbiParameters(parseAbiParameters('uint256'), [net]),
      },
    ];
    const claimClient = makeReceiptMocks({
      txHash: claimTx,
      blockNumber: blockNum,
      blockTimestamp: blockTs,
      logs: claimLogs,
      slips: {
        '101': [USDC_BASE_ADDRESS, gross, blockTs - 10, NO_TAKE_BACK_LOCK, payerA, payerA, SlipStatus.CASHED],
      },
    });

    const badGrossBundle = await createSignedPaymentReceipt({
      vault: 'v33',
      slipId: '101',
      txHash: claimTx,
      blockNumber: blockNum,
      blockTimestamp: blockTs,
      settlementType: 'claim',
      asset: 'USDC',
      grossAmount: gross + 1_000n,
      feeAmount: fee + 1_000n,
      netAmount: net,
      recipient: merchant,
    });
    expect(
      (await verifyPaymentReceiptOnChain(claimClient, badGrossBundle, {
        expectedRecipient: merchant,
        expectedAsset: 'USDC',
      })).code,
    ).toBe('AMOUNT_MISMATCH');

    const { bundle: issuedClaim, paymentKey: claimKey } = await issueVerifiedPaymentReceipt(
      claimClient,
      {
        vault: 'v33',
        slipId: '101',
        txHash: claimTx,
        settlementType: 'claim',
        asset: 'USDC',
        recipient: merchant,
        orderId: 'ord-claim-1',
      },
      { signer: issuer },
    );
    expect(claimKey).toBe(`cs1:8453:${claimTx.toLowerCase()}:e0`);
    const verifiedClaim = await verifyPaymentReceiptOnChain(claimClient, issuedClaim, {
      expectedRecipient: merchant,
      expectedAsset: 'USDC',
      minNetAmount: net,
      expectedIssuer: issuer.address,
      expectedOrderId: 'ord-claim-1',
      expectedPayer: payerA,
    });
    expect(verifiedClaim.valid).toBe(true);
    expect(verifiedClaim.isPayment).toBe(true);
    expect(verifiedClaim.issuerVerified).toBe(true);
    expect(verifiedClaim.paymentKey).toBe(claimKey);

    // Without expectedIssuer, issuerVerified MUST be omitted (F-RELAY-217)
    const unpinnedRes = await verifyPaymentReceiptOnChain(claimClient, issuedClaim, {
      expectedRecipient: merchant,
      expectedAsset: 'USDC',
    });
    expect(unpinnedRes.valid).toBe(true);
    expect(unpinnedRes.issuerVerified).toBeUndefined();

    // 2. swap_pay: input slip is cbBTC (inAsset), output to merchant is USDC (outAsset) from TradeRouter!
    const swapTx = keccak256(stringToHex('l1-swap-tx'));
    const swapOut = 5_000_000n;
    const swapClient = makeReceiptMocks({
      txHash: swapTx,
      blockNumber: blockNum,
      blockTimestamp: blockTs,
      logs: [
        {
          address: CANONICAL_TRADE_ROUTER_V33_ADDRESS,
          topics: encodeEventTopics({
            abi: CRYPTO_SLIP_TRADE_ROUTER_V32_ABI,
            eventName: 'SlipSwappedAndPaid',
            args: { inputSlipId: 202n, changeSlipId: 0n, merchant },
          }) as Hex[],
          data: encodeAbiParameters(parseAbiParameters('address, address, uint256, uint256'), [
            CBBTC_BASE_ADDRESS,
            USDC_BASE_ADDRESS,
            10_000n,
            swapOut,
          ]),
        },
        {
          address: USDC_BASE_ADDRESS,
          topics: encodeEventTopics({
            abi: ERC20_PERMIT_EIP3009_ABI,
            eventName: 'Transfer',
            args: { from: CANONICAL_TRADE_ROUTER_V33_ADDRESS, to: merchant },
          }) as Hex[],
          data: encodeAbiParameters(parseAbiParameters('uint256'), [swapOut]),
        },
      ],
      slips: {
        '202': [CBBTC_BASE_ADDRESS, 10_000n, blockTs - 10, 0, payerA, payerA, SlipStatus.CASHED],
      },
    });
    const issuedSwap = await issueVerifiedPaymentReceipt(swapClient, {
      vault: 'v33',
      slipId: '202',
      txHash: swapTx,
      settlementType: 'swap_pay',
      asset: 'USDC',
      recipient: merchant,
    });
    expect(issuedSwap.bundle.netAmount).toBe(swapOut.toString(10));
    // Router Transfer MUST NOT also verify as direct_transfer (F-RELAY-205 route 9)
    const fakeDirectFromSwap = await createSignedPaymentReceipt({
      vault: 'v33',
      slipId: '0',
      txHash: swapTx,
      blockNumber: blockNum,
      blockTimestamp: blockTs,
      settlementType: 'direct_transfer',
      asset: 'USDC',
      grossAmount: swapOut,
      feeAmount: 0n,
      netAmount: swapOut,
      recipient: merchant,
    });
    expect(
      (await verifyPaymentReceiptOnChain(swapClient, fakeDirectFromSwap, {
        expectedRecipient: merchant,
        expectedAsset: 'USDC',
      })).code,
    ).toBe('NO_MATCHING_PAYMENT');

    // 3. Direct ERC-20 with 2 distinct senders -> AMBIGUOUS_PAYER unless expectedPayer specified
    const multiTx = keccak256(stringToHex('l1-multi-direct-tx'));
    const multiClient = makeReceiptMocks({
      txHash: multiTx,
      blockNumber: blockNum,
      blockTimestamp: blockTs,
      logs: [
        {
          address: USDC_BASE_ADDRESS,
          topics: encodeEventTopics({
            abi: ERC20_PERMIT_EIP3009_ABI,
            eventName: 'Transfer',
            args: { from: payerA, to: merchant },
          }) as Hex[],
          data: encodeAbiParameters(parseAbiParameters('uint256'), [1_000_000n]),
        },
        {
          address: USDC_BASE_ADDRESS,
          topics: encodeEventTopics({
            abi: ERC20_PERMIT_EIP3009_ABI,
            eventName: 'Transfer',
            args: { from: payerB, to: merchant },
          }) as Hex[],
          data: encodeAbiParameters(parseAbiParameters('uint256'), [1_000_000n]),
        },
      ],
    });
    const directBundle = await createSignedPaymentReceipt({
      vault: 'v33',
      slipId: '0',
      txHash: multiTx,
      blockNumber: blockNum,
      blockTimestamp: blockTs,
      settlementType: 'direct_transfer',
      asset: 'USDC',
      grossAmount: '1000000',
      feeAmount: '0',
      netAmount: '1000000',
      recipient: merchant,
    });
    expect(
      (await verifyPaymentReceiptOnChain(multiClient, directBundle, {
        expectedRecipient: merchant,
        expectedAsset: 'USDC',
      })).code,
    ).toBe('AMBIGUOUS_PAYER');
    const resA = await verifyPaymentReceiptOnChain(multiClient, directBundle, {
      expectedRecipient: merchant,
      expectedAsset: 'USDC',
      expectedPayer: payerA,
    });
    const resB = await verifyPaymentReceiptOnChain(multiClient, directBundle, {
      expectedRecipient: merchant,
      expectedAsset: 'USDC',
      expectedPayer: payerB,
    });
    expect(resA.valid).toBe(true);
    expect(resB.valid).toBe(true);
    expect(resA.paymentKey).not.toBe(resB.paymentKey);

    // 4. ETH direct_transfer validates tx.from
    const ethTx = keccak256(stringToHex('l1-eth-direct-tx'));
    const ethClient = makeReceiptMocks({
      txHash: ethTx,
      blockNumber: blockNum,
      blockTimestamp: blockTs,
      logs: [],
      tx: { from: payerA, to: merchant, value: 1_000_000_000_000_000n },
    });
    const ethBundle = await createSignedPaymentReceipt({
      vault: 'v33',
      slipId: '0',
      txHash: ethTx,
      blockNumber: blockNum,
      blockTimestamp: blockTs,
      settlementType: 'direct_transfer',
      asset: 'ETH',
      grossAmount: '1000000000000000',
      feeAmount: '0',
      netAmount: '1000000000000000',
      recipient: merchant,
    });
    const ethOk = await verifyPaymentReceiptOnChain(ethClient, ethBundle, {
      expectedRecipient: merchant,
      expectedAsset: 'ETH',
      expectedPayer: payerA,
    });
    expect(ethOk.valid).toBe(true);
    expect(ethOk.paymentKey).toBe(`cs1:8453:${ethTx.toLowerCase()}:eth`);
    expect(
      (await verifyPaymentReceiptOnChain(ethClient, ethBundle, {
        expectedRecipient: merchant,
        expectedAsset: 'ETH',
        expectedPayer: payerB,
      })).code,
    ).toBe('PAYER_MISMATCH');

    // 5. keep & mint opt-in returns isPayment:false with NO amounts or paymentKey; minNetAmount always refuses
    const mintTx = keccak256(stringToHex('l1-mint-tx'));
    const mintClient = makeReceiptMocks({
      txHash: mintTx,
      blockNumber: blockNum,
      blockTimestamp: blockTs,
      logs: [
        {
          address: CANONICAL_VAULT_V33_ADDRESS,
          topics: encodeEventTopics({
            abi: CRYPTO_SLIP_VAULT_V32_ABI,
            eventName: 'SlipMinted',
            args: { slipId: 505n, creator: payerA, asset: NATIVE_ETH_ADDRESS },
          }) as Hex[],
          data: encodeAbiParameters(parseAbiParameters('uint256, address, uint48'), [
            1_000_000_000_000_000n,
            payerB,
            0,
          ]),
        },
      ],
      slips: {
        '505': [NATIVE_ETH_ADDRESS, 1_000_000_000_000_000n, blockTs, 0, payerA, payerB, SlipStatus.ACTIVE],
      },
    });
    const mintBundle = await createSignedPaymentReceipt({
      vault: 'v33',
      slipId: '505',
      txHash: mintTx,
      blockNumber: blockNum,
      blockTimestamp: blockTs,
      settlementType: 'mint',
      asset: 'ETH',
      grossAmount: '1000000000000000',
      feeAmount: '0',
      netAmount: '1000000000000000',
      recipient: merchant,
    });
    await expect(
      issueVerifiedPaymentReceipt(mintClient, {
        vault: 'v33',
        slipId: '505',
        txHash: mintTx,
        settlementType: 'mint',
        asset: 'ETH',
        recipient: merchant,
      }),
    ).rejects.toThrow(ReceiptIssueError);
    expect(
      (await verifyPaymentReceiptOnChain(mintClient, mintBundle, {
        expectedRecipient: merchant,
        expectedAsset: 'ETH',
        minNetAmount: 1n,
        allowedSettlementTypes: ['mint'],
      })).code,
    ).toBe('NOT_A_PAYMENT');
    const optInMint = await verifyPaymentReceiptOnChain(mintClient, mintBundle, {
      expectedRecipient: merchant,
      expectedAsset: 'ETH',
      allowedSettlementTypes: ['mint'],
    });
    expect(optInMint.valid).toBe(true);
    expect(optInMint.isPayment).toBe(false);
    expect(optInMint.claimSigner).toBe(payerB);
    expect(optInMint.verifiedNetAmount).toBeUndefined();
    expect(optInMint.paymentKey).toBeUndefined();
  });

  it('A9 & A11: redeemPaymentReceipt enforces once-only & retainedSinceSec; HTML/CSV/emoji label hardening works', async () => {
    const txHash = keccak256(stringToHex('l1-a9-a11-tx'));
    const client = makeReceiptMocks({
      txHash,
      blockNumber: blockNum,
      blockTimestamp: blockTs,
      logs: [
        {
          address: USDC_BASE_ADDRESS,
          topics: encodeEventTopics({
            abi: ERC20_PERMIT_EIP3009_ABI,
            eventName: 'Transfer',
            args: { from: payerA, to: merchant },
          }) as Hex[],
          data: encodeAbiParameters(parseAbiParameters('uint256'), [2_000_000n]),
        },
      ],
    });
    // Emoji at 64-code-point boundary does NOT create lone surrogates!
    const emojiLabel = `${'A'.repeat(63)}🎉🚀`;
    const bundle = await createSignedPaymentReceipt({
      vault: 'v33',
      slipId: '0',
      txHash,
      blockNumber: blockNum,
      blockTimestamp: blockTs,
      settlementType: 'direct_transfer',
      asset: 'USDC',
      grossAmount: '2000000',
      feeAmount: '0',
      netAmount: '2000000',
      recipient: merchant,
      merchantLabel: emojiLabel,
      signer: issuer,
    });
    expect(bundle.merchantLabel).toBe(`${'A'.repeat(63)}🎉`);

    // Store created AFTER blockTs -> refuses PROOF_TOO_OLD
    const newerStore = createInMemoryPaymentReplayStore({ nowSec: () => blockTs + 10 });
    const tooOld = await redeemPaymentReceipt(client, bundle, {
      expectedRecipient: merchant,
      expectedAsset: 'USDC',
      replayStore: newerStore,
      nowSec: () => blockTs + 20,
    });
    expect(tooOld.status).toBe('invalid');
    if (tooOld.status === 'invalid') expect(tooOld.verification.code).toBe('PROOF_TOO_OLD');

    // Store created BEFORE blockTs -> first redeem succeeds, second returns already_redeemed
    const store = createInMemoryPaymentReplayStore({ nowSec: () => blockTs - 10 });
    const r1 = await redeemPaymentReceipt(client, bundle, {
      expectedRecipient: merchant,
      expectedAsset: 'USDC',
      replayStore: store,
      nowSec: () => blockTs + 5,
      purpose: 'order-checkout',
    });
    expect(r1.status).toBe('redeemed');
    const r2 = await redeemPaymentReceipt(client, bundle, {
      expectedRecipient: merchant,
      expectedAsset: 'USDC',
      replayStore: store,
      nowSec: () => blockTs + 6,
    });
    expect(r2.status).toBe('already_redeemed');

    // HTML verification binding & XSS escaping (including malformed blockNumber & bad timestamp)
    const malformed = {
      ...bundle,
      blockNumber: '<img src=x onerror=1>' as unknown as number,
      blockTimestamp: Number.NaN,
    };
    const htmlBad = renderPrintableReceiptHtml(malformed);
    expect(htmlBad).toContain('Not checked on chain');
    expect(htmlBad).toContain('Stated amount');
    expect(htmlBad).toContain('Invalid timestamp');
    expect(htmlBad).not.toContain('<img src=x onerror=1>');

    // Mismatched verification object does NOT get "Confirmed"
    if (r1.status === 'redeemed') {
      const otherBundle = { ...bundle, netAmount: '9999999' };
      expect(renderPrintableReceiptHtml(otherBundle, r1.verification)).toContain('Not checked on chain');
      expect(renderPrintableReceiptHtml(bundle, r1.verification)).toContain('Confirmed');
    }

    // CSV lower-cases txHash & recipient and refuses duplicates unless allowSameTransaction:true
    const row = formatReceiptCsvRow(bundle);
    expect(row).toContain(`"${txHash.toLowerCase()}"`);
    expect(row).toContain(`"${merchant.toLowerCase()}"`);
    expect(() => formatReceiptsCsv([bundle, { ...bundle, orderId: 'other' }])).toThrow(ReceiptExportError);
    expect(
      formatReceiptsCsv([bundle, { ...bundle, orderId: 'other' }], { allowSameTransaction: true }).split('\n'),
    ).toHaveLength(3);

    // 3R m-4: redeemPaymentReceipt with allowedSettlementTypes:['keep'] returns valid:false NOT_A_PAYMENT (never valid:true under status:'invalid')
    const keepTx = keccak256(stringToHex('3r-keep-redeem-tx'));
    const keepClient = makeReceiptMocks({
      txHash: keepTx,
      blockNumber: blockNum,
      blockTimestamp: blockTs,
      logs: [
        {
          address: CANONICAL_VAULT_V33_ADDRESS,
          topics: encodeEventTopics({
            abi: CRYPTO_SLIP_VAULT_V32_ABI,
            eventName: 'SlipAccepted',
            args: { slipId: 505n, previousOwner: payerA, newHolder: merchant },
          }) as Hex[],
          data: encodeAbiParameters(parseAbiParameters('address, bool'), [merchant, true]),
        },
      ],
      slips: {
        '505': [USDC_BASE_ADDRESS, 2_000_000n, blockTs - 10, 0, payerA, merchant, SlipStatus.ACTIVE],
      },
    });
    const keepBundle = await createSignedPaymentReceipt({
      vault: 'v33',
      slipId: '505',
      txHash: keepTx,
      blockNumber: blockNum,
      blockTimestamp: blockTs,
      settlementType: 'keep',
      asset: 'USDC',
      grossAmount: '2000000',
      feeAmount: '0',
      netAmount: '2000000',
      recipient: merchant,
    });
    const keepRedeem = await redeemPaymentReceipt(keepClient, keepBundle, {
      expectedRecipient: merchant,
      expectedAsset: 'USDC',
      allowedSettlementTypes: ['keep'],
      replayStore: store,
      nowSec: () => blockTs + 10,
    });
    expect(keepRedeem.status).toBe('invalid');
    if (keepRedeem.status === 'invalid') {
      expect(keepRedeem.verification.valid).toBe(false);
      expect(keepRedeem.verification.code).toBe('NOT_A_PAYMENT');
    }

    // 3R m-6: issueVerifiedPaymentReceipt validates vault ('v33'|'v32') and orderDigest consistency
    await expect(
      issueVerifiedPaymentReceipt(client, {
        vault: 'v2' as unknown as 'v33',
        slipId: '0',
        txHash,
        settlementType: 'direct_transfer',
        asset: 'USDC',
        recipient: merchant,
      }),
    ).rejects.toMatchObject({ code: 'BUNDLE_INVALID' });

    await expect(
      issueVerifiedPaymentReceipt(client, {
        vault: 'v33',
        slipId: '0',
        txHash,
        settlementType: 'direct_transfer',
        asset: 'USDC',
        recipient: merchant,
        orderDigest: keccak256(stringToHex('orphan-digest')),
      }),
    ).rejects.toMatchObject({ code: 'ORDER_FIELDS_INVALID' });

    await expect(
      issueVerifiedPaymentReceipt(client, {
        vault: 'v33',
        slipId: '0',
        txHash,
        settlementType: 'direct_transfer',
        asset: 'USDC',
        recipient: merchant,
        orderId: 'ord-123',
        orderDigest: keccak256(stringToHex('wrong-order')),
      }),
    ).rejects.toMatchObject({ code: 'ORDER_FIELDS_INVALID' });
  });
});
