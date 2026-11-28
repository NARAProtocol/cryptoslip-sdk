import { describe, expect, it, vi } from 'vitest';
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
  TREASURY_SAFE_ADDRESS,
  USDC_BASE_ADDRESS,
  ZERO_ADDRESS,
  deductProtocolFeeCeiling,
} from '../../constants.js';
import { signCashPermit } from '../../permits.js';
import {
  RefundMintRecoveryError,
  RelaySettlementError,
  TollboothConfigError,
  X_CRYPTOSLIP_ERROR_HEADER,
  X_CRYPTOSLIP_PARTNER_KEY_HEADER,
  X_ORDER_ID_HEADER,
  X_PAYMENT_RECEIPT_HEADER,
  X_PAYMENT_REFUND_AMOUNT_HEADER,
  X_PAYMENT_REFUND_SLIP_HEADER,
  X_PAYMENT_REFUND_SLIP_ID_HEADER,
  X_PAYMENT_REFUND_STATUS_HEADER,
  X_PAYMENT_RESUME_HEADER,
  X_SLIP_HEADER,
  attachRefundSlipHeader,
  createCryptoSlipTollbooth,
  createDefaultRelaySettler,
  issueRefundSlip,
  normalizeOrderId,
  signPaymentProof,
  withCryptoSlip,
  type CryptoSlipSettlementContext,
  type TollboothPublicClient,
} from '../../middleware.js';
import {
  createInMemoryPaymentReplayStore,
  type PaymentReplayStore,
} from '../../replayStore.js';

function makeRng(seed: number) {
  let s = seed >>> 0;
  return () => {
    s ^= s << 13;
    s ^= s >>> 17;
    s ^= s << 5;
    return s >>> 0;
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

describe('Group 3 L2–L4 — Tollbooth, Adapters, Orders, Fees, Relay Settler & Refunds', () => {
  const merchant = privateKeyToAccount(generatePrivateKey()).address;
  const creator = privateKeyToAccount(generatePrivateKey()).address;
  const claimKey = generatePrivateKey();
  const claimAcct = privateKeyToAccount(claimKey);
  const otherAcct = privateKeyToAccount(generatePrivateKey());
  const blockNum = 41_500_000n;
  const baseTs = 1_795_600_000;

  it('C1 & ON-R1-34: enforces config checks, blocks TREASURY_SAFE_ADDRESS, rejects removed unsafe options, and fixes F-FEE-201 double gross-up', () => {
    const dummyPc = {
      getChainId: async () => 8453,
      getBlock: async () => ({ timestamp: BigInt(baseTs) }),
      readContract: async () => 0n,
      getTransactionReceipt: async () => ({ status: 'success' as const, blockNumber: blockNum, logs: [] }),
    };

    // ON-R1-34: TREASURY_SAFE_ADDRESS is blocked
    expect(() =>
      createCryptoSlipTollbooth({
        merchantAddress: TREASURY_SAFE_ADDRESS,
        minNetAmount: 1_000_000n,
        publicClient: dummyPc,
      }),
    ).toThrow(TollboothConfigError);

    // Removed options throw TollboothConfigError
    expect(() =>
      createCryptoSlipTollbooth({
        merchantAddress: merchant,
        minNetAmount: 1_000_000n,
        publicClient: dummyPc,
        verifySettledTxOnChain: false,
      } as any),
    ).toThrow(TollboothConfigError);
    expect(() =>
      createCryptoSlipTollbooth({
        merchantAddress: merchant,
        minNetAmount: 1_000_000n,
        publicClient: dummyPc,
        replayGuard: {},
      } as any),
    ).toThrow(TollboothConfigError);

    // Invalid merchantLabel / appOrigin / timeouts throw TollboothConfigError
    expect(() =>
      createCryptoSlipTollbooth({
        merchantAddress: merchant,
        minNetAmount: 1_000_000n,
        merchantLabel: 'Bad\nLabel',
        publicClient: dummyPc,
      }),
    ).toThrow(TollboothConfigError);
    expect(() =>
      createCryptoSlipTollbooth({
        merchantAddress: merchant,
        minNetAmount: 1_000_000n,
        appOrigin: 'http://evil.example',
        publicClient: dummyPc,
      }),
    ).toThrow(TollboothConfigError);

    // F-FEE-201: computeChallenge passes minNetAmount (NOT grossRequired) into buildPopupCheckoutUrl
    // 10.00 USDC net -> checkout URL must encode 10 (gross-up applied ONCE by checkout), NOT 10.050252!
    const tb = createCryptoSlipTollbooth({
      merchantAddress: merchant,
      asset: 'USDC',
      minNetAmount: 10_000_000n,
      feeMode: 'payer_gross_up',
      publicClient: dummyPc,
    });
    const ch = tb.computeChallenge(10_000_000n, 'ord-1');
    expect(ch.minNetAmount).toBe('10000000');
    expect(ch.grossAmountRequired).toBe('10050252');
    // Encoded amount in checkoutUrl is 10 (not 10.050252) so checkout adds 0.5% only ONCE
    expect(ch.checkoutUrl).toContain('_10&order=ord-1');
    expect(ch.checkoutUrl).not.toContain('10-05');
  });

  it('C1.7: createDefaultRelaySettler drops retired relay1, pins partner key to primary origin only, and treats 451 as final', async () => {
    const calledUrls: string[] = [];
    const seenPartnerKeys: Array<{ url: string; hasKey: boolean }> = [];

    // Default gateway list has ONLY WORKER_RELAY_GATEWAY (no relay1.cryptoslip.tech!)
    const defaultSettler = createDefaultRelaySettler({
      partnerApiKey: 'csk_test_secret_key',
      fetchFn: (async (url: string | URL | Request, init?: RequestInit) => {
        const s = String(url);
        calledUrls.push(s);
        const h = init?.headers as Record<string, string> | undefined;
        seenPartnerKeys.push({ url: s, hasKey: Boolean(h?.[X_CRYPTOSLIP_PARTNER_KEY_HEADER]) });
        return new Response(JSON.stringify({ error: 'Unavailable' }), { status: 503 });
      }) as typeof fetch,
    });

    await expect(
      defaultSettler({
        mode: 'cash',
        vault: 'v33',
        vaultAddress: CANONICAL_VAULT_V33_ADDRESS,
        merchantAddress: merchant,
        asset: 'USDC',
        grossAmount: 1_000_000n,
        expectedNetAmount: 995_000n,
        relayBody: {},
      }),
    ).rejects.toThrow(RelaySettlementError);
    expect(calledUrls).toHaveLength(1);
    expect(calledUrls[0]).not.toContain('relay1.cryptoslip.tech');

    // Multi-gateway: partner key sent ONLY to primary origin, NEVER leaked to secondary
    const multiKeys: Array<{ url: string; hasKey: boolean }> = [];
    const multiSettler = createDefaultRelaySettler({
      relayUrls: ['https://primary.example', 'https://secondary.example'],
      partnerApiKey: 'csk_pinned_only',
      fetchFn: (async (url: string | URL | Request, init?: RequestInit) => {
        const s = String(url);
        const h = init?.headers as Record<string, string> | undefined;
        multiKeys.push({ url: s, hasKey: Boolean(h?.[X_CRYPTOSLIP_PARTNER_KEY_HEADER]) });
        return new Response(JSON.stringify({ error: '503' }), { status: 503 });
      }) as typeof fetch,
    });
    try {
      await multiSettler({
        mode: 'cash',
        vault: 'v33',
        vaultAddress: CANONICAL_VAULT_V33_ADDRESS,
        merchantAddress: merchant,
        asset: 'USDC',
        grossAmount: 1_000_000n,
        expectedNetAmount: 995_000n,
        relayBody: {},
      });
    } catch (err) {
      expect(err).toBeInstanceOf(RelaySettlementError);
      expect((err as RelaySettlementError).definitePreBroadcast).toBe(false);
    }
    expect(multiKeys).toEqual([
      { url: 'https://primary.example/api/relay/cash', hasKey: true },
      { url: 'https://secondary.example/api/relay/cash', hasKey: false },
    ]);

    // HTTP 451 is final (stops failover) and sets definitePreBroadcast=true on primary
    let count451 = 0;
    const settler451 = createDefaultRelaySettler({
      relayUrls: ['https://primary.example', 'https://secondary.example'],
      fetchFn: (async () => {
        count451 += 1;
        return new Response(JSON.stringify({ error: 'Blocked' }), { status: 451 });
      }) as typeof fetch,
    });
    try {
      await settler451({
        mode: 'cash',
        vault: 'v33',
        vaultAddress: CANONICAL_VAULT_V33_ADDRESS,
        merchantAddress: merchant,
        asset: 'USDC',
        grossAmount: 1_000_000n,
        expectedNetAmount: 995_000n,
        relayBody: {},
      });
      throw new Error('expected throw');
    } catch (err) {
      expect(err).toBeInstanceOf(RelaySettlementError);
      expect((err as RelaySettlementError).definitePreBroadcast).toBe(true);
      expect((err as RelaySettlementError).status).toBe(451);
    }
    expect(count451).toBe(1);
  });

  it('C2, C3, C5, C7, F-FEE-202: enforces store gate, Path C signed payer proof, ERC-1271, merchant_absorbs parity, and orderId rules', async () => {
    let now = baseTs + 5;
    const sharedStore = makeSharedStore(() => now);
    const txHash = keccak256(stringToHex('l3-pathc-shared-tx'));
    const gross = 1_000_000n;
    const net = deductProtocolFeeCeiling(gross); // 995,000

    const cashLogs = [
      {
        address: CANONICAL_VAULT_V33_ADDRESS,
        topics: encodeEventTopics({
          abi: CRYPTO_SLIP_VAULT_V32_ABI,
          eventName: 'SlipCashed',
          args: { slipId: 401n, recipient: merchant, relayer: ZERO_ADDRESS },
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

    const pc: TollboothPublicClient = {
      getChainId: async () => 8453,
      getBlock: async () => ({ timestamp: BigInt(baseTs), number: blockNum }),
      readContract: async ({ functionName }) => {
        if (functionName === 'slips') {
          return [
            USDC_BASE_ADDRESS,
            gross,
            BigInt(baseTs - 30),
            NO_TAKE_BACK_LOCK,
            creator,
            claimAcct.address,
            SlipStatus.CASHED,
          ] as const;
        }
        return 0n;
      },
      getTransactionReceipt: async () => ({
        status: 'success',
        blockNumber: blockNum,
        transactionHash: txHash,
        logs: cashLogs,
      }),
    };

    // 1. Without shared store or singleProcess -> 503 replay_store_required (0 RPCs)
    const gatedTb = createCryptoSlipTollbooth({
      merchantAddress: merchant,
      asset: 'USDC',
      minNetAmount: gross,
      publicClient: pc,
    });
    const proof = await signPaymentProof(claimAcct, { merchant, txHash });
    const gatedRes = await gatedTb.verifyRequest(
      new Request('https://shop.example/api', { headers: proof }),
    );
    expect(gatedRes.ok).toBe(false);
    if (!gatedRes.ok) {
      expect(gatedRes.response.status).toBe(503);
      expect(gatedRes.response.headers.get(X_CRYPTOSLIP_ERROR_HEADER)).toBe('replay_store_required');
    }

    // 2. Non-CryptoSlip Authorization header (e.g. Bearer jwt) is ignored -> 402 payment_required
    const bearerRes = await gatedTb.verifyRequest(
      new Request('https://shop.example/api', { headers: { Authorization: 'Bearer some-jwt' } }),
    );
    expect(bearerRes.ok).toBe(false);
    if (!bearerRes.ok) {
      expect(bearerRes.response.status).toBe(402);
      expect(bearerRes.response.headers.get(X_CRYPTOSLIP_ERROR_HEADER)).toBe('payment_required');
    }

    // 3. F-RELAY-221: Without resolveOrderId, inbound X-Order-Id is completely ignored (never recorded!)
    //    AND F-FEE-202: merchant_absorbs accepts 995,000 net on a 1,000,000 gross vault settlement with overpaidNetAmount === 0n!
    const tb1 = createCryptoSlipTollbooth({
      merchantAddress: merchant,
      asset: 'USDC',
      minNetAmount: gross,
      feeMode: 'merchant_absorbs',
      publicClient: pc,
      replayStore: sharedStore,
      nowSec: () => now,
    });
    const tb2 = createCryptoSlipTollbooth({
      merchantAddress: merchant,
      asset: 'USDC',
      minNetAmount: gross,
      feeMode: 'merchant_absorbs',
      publicClient: pc,
      replayStore: sharedStore,
      nowSec: () => now,
    });

    // Wrong payer signature -> 402 payer_mismatch
    const wrongPayerProof = await signPaymentProof(otherAcct, { merchant, txHash });
    const mismatchRes = await tb1.verifyRequest(
      new Request('https://shop.example/api', { headers: wrongPayerProof }),
    );
    expect(mismatchRes.ok).toBe(false);
    if (!mismatchRes.ok) {
      expect(mismatchRes.response.status).toBe(402);
      expect(mismatchRes.response.headers.get(X_CRYPTOSLIP_ERROR_HEADER)).toBe('payer_mismatch');
    }

    // Valid payer proof + ignored attacker X-Order-Id
    const ok1 = await tb1.verifyRequest(
      new Request('https://shop.example/api', {
        headers: { ...proof, [X_ORDER_ID_HEADER]: 'attacker-injected-order' },
      }),
    );
    expect(ok1.ok).toBe(true);
    if (ok1.ok) {
      expect(ok1.context.confirmed).toBe(true);
      expect(ok1.context.orderId).toBeUndefined();
      expect(ok1.context.receipt.orderId).toBeUndefined();
      expect(ok1.context.netAmount).toBe(net);
      expect(ok1.context.minNetAmountRequired).toBe(net);
      expect(ok1.context.overpaidNetAmount).toBe(0n);
    }

    // Second instance sharing store sees already_used (409) AND returns stored X-Payment-Receipt because caller proved ownership!
    const replay2 = await tb2.verifyRequest(
      new Request('https://shop.example/api', { headers: proof }),
    );
    expect(replay2.ok).toBe(false);
    if (!replay2.ok) {
      expect(replay2.response.status).toBe(409);
      expect(replay2.response.headers.get(X_CRYPTOSLIP_ERROR_HEADER)).toBe('already_used');
      expect(replay2.response.headers.get(X_PAYMENT_RECEIPT_HEADER)).toBeTruthy();
    }

    // 4. normalizeOrderId + resolveOrderId returning undefined rejects client X-Order-Id with 400
    expect(normalizeOrderId('ord-123_OK')).toBe('ord-123_OK');
    expect(normalizeOrderId('bad<script>')).toBeUndefined();
    expect(normalizeOrderId('has space')).toBeUndefined();

    const tbOrderUndef = createCryptoSlipTollbooth({
      merchantAddress: merchant,
      asset: 'USDC',
      minNetAmount: gross,
      resolveOrderId: () => undefined,
      publicClient: pc,
      replayStore: sharedStore,
    });
    const orderMismatch = await tbOrderUndef.verifyRequest(
      new Request('https://shop.example/api', {
        headers: { ...proof, [X_ORDER_ID_HEADER]: 'client-made-up' },
      }),
    );
    expect(orderMismatch.ok).toBe(false);
    if (!orderMismatch.ok) {
      expect(orderMismatch.response.status).toBe(400);
      expect(orderMismatch.response.headers.get(X_CRYPTOSLIP_ERROR_HEADER)).toBe('order_id_mismatch');
    }
  });

  it('C4.6–C4.8 & C7: Path B pending timeout -> X-Payment-Resume authenticated retry serves once, bare Path B replay gets no receipt', async () => {
    const now = baseTs + 10;
    const sharedStore = makeSharedStore(() => now);
    const txHash = keccak256(stringToHex('l3-pathb-resume-tx'));
    const gross = 1_500_000n;
    const net = deductProtocolFeeCeiling(gross);
    let txMined = false;

    const pc: TollboothPublicClient = {
      getChainId: async () => 8453,
      getBlock: async () => ({ timestamp: BigInt(baseTs), number: blockNum }),
      readContract: async ({ functionName }) => {
        if (functionName === 'slips') {
          return [
            USDC_BASE_ADDRESS,
            gross,
            BigInt(baseTs - 20),
            NO_TAKE_BACK_LOCK,
            creator,
            claimAcct.address,
            txMined ? SlipStatus.CASHED : SlipStatus.ACTIVE,
          ] as const;
        }
        return 0n;
      },
      getTransactionReceipt: async () => {
        if (!txMined) throw new Error('tx not found yet');
        return {
          status: 'success',
          blockNumber: blockNum,
          transactionHash: txHash,
          logs: [
            {
              address: CANONICAL_VAULT_V33_ADDRESS,
              topics: encodeEventTopics({
                abi: CRYPTO_SLIP_VAULT_V32_ABI,
                eventName: 'SlipCashed',
                args: { slipId: 555n, recipient: merchant, relayer: ZERO_ADDRESS },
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
          ],
        };
      },
    };

    const deadline = BigInt(baseTs + 900);
    const signed = await signCashPermit(claimKey, {
      slipId: 555n,
      recipient: merchant,
      nonce: 0n,
      deadline,
      relayer: ZERO_ADDRESS,
      vault: 'v33',
    });
    const permitHeader = JSON.stringify({
      kind: 'cash',
      vault: 'v33',
      slipId: '555',
      recipient: merchant,
      relayer: ZERO_ADDRESS,
      deadline: deadline.toString(10),
      signature: signed.signature,
    });

    const tb = createCryptoSlipTollbooth({
      merchantAddress: merchant,
      asset: 'USDC',
      minNetAmount: 1_000_000n,
      publicClient: pc,
      replayStore: sharedStore,
      settlementTimeoutMs: 5_000,
      settlementPollMs: 5_000, // Exits quickly if we short-circuit below? Let's use fake timers or wait? Wait: 5s is too slow for unit tests; instead test indeterminate settler throw -> settlement_unknown + direct C4.8 pending!
      nowSec: () => now,
      settler: async () => {
        throw new Error('upstream gateway timeout after possible broadcast');
      },
    });

    // Step 1: Indeterminate settler failure -> 402 settlement_unknown with CSPRNG resumeToken
    const unknownRes = await tb.verifyRequest(
      new Request('https://shop.example/api', { headers: { [X_SLIP_HEADER]: permitHeader } }),
    );
    expect(unknownRes.ok).toBe(false);
    if (unknownRes.ok) throw new Error('expected 402');
    expect(unknownRes.response.status).toBe(402);
    expect(unknownRes.response.headers.get(X_CRYPTOSLIP_ERROR_HEADER)).toBe('settlement_unknown');
    const body1 = (await unknownRes.response.json()) as { resumeToken?: string };
    expect(body1.resumeToken).toMatch(/^[0-9a-f]{64}$/);

    // Step 2: Bare Path B replay (attacker copied permit signature from calldata, has NO resumeToken) -> 409 already_used with NO receipt!
    const bareReplay = await tb.verifyRequest(
      new Request('https://shop.example/api', { headers: { [X_SLIP_HEADER]: permitHeader } }),
    );
    expect(bareReplay.ok).toBe(false);
    if (!bareReplay.ok) {
      expect(bareReplay.response.status).toBe(409);
      expect(bareReplay.response.headers.get(X_CRYPTOSLIP_ERROR_HEADER)).toBe('already_used');
      expect(bareReplay.response.headers.get(X_PAYMENT_RECEIPT_HEADER)).toBeNull();
    }

    // Step 3: Even while slip is pending in store, Path C with payer signature recovers immediately once mined!
    txMined = true;
    const proofC = await signPaymentProof(claimAcct, { merchant, txHash });
    const recoveredC = await tb.verifyRequest(
      new Request('https://shop.example/api', { headers: proofC }),
    );
    expect(recoveredC.ok).toBe(true);

    // Step 4: Now test pending WITH txHash + X-Payment-Resume resume path via a direct pending record
    const store2 = makeSharedStore(() => now);
    const tbResume = createCryptoSlipTollbooth({
      merchantAddress: merchant,
      asset: 'USDC',
      minNetAmount: 1_000_000n,
      publicClient: pc,
      replayStore: store2,
      nowSec: () => now,
      settler: async () => ({ txHash }),
    });
    const resumeToken = 'ab'.repeat(32);
    const slipKey = `slip:${CANONICAL_VAULT_V33_ADDRESS.toLowerCase()}:555`;
    const acq = await store2.tryAcquire(slipKey, { leaseSec: 60 });
    expect(acq.state).toBe('acquired');
    const { sha256 } = await import('@noble/hashes/sha256');
    const tokHash = `0x${Array.from(sha256(new TextEncoder().encode(resumeToken)), (b) =>
      b.toString(16).padStart(2, '0'),
    ).join('')}` as Hex;
    if (acq.state === 'acquired') {
      await store2.commit(
        slipKey,
        acq.lease,
        { status: 'pending', path: 'B', txHash, resumeTokenHash: tokHash, at: now },
        { ttlSec: 900 },
      );
    }

    // Authenticated retry with X-Payment-Resume serves ONCE!
    const resumed = await tbResume.verifyRequest(
      new Request('https://shop.example/api', {
        headers: { [X_SLIP_HEADER]: permitHeader, [X_PAYMENT_RESUME_HEADER]: resumeToken },
      }),
    );
    expect(resumed.ok).toBe(true);

    // Second retry with SAME resumeToken returns 409 already_used WITH stored receipt!
    const resumedAgain = await tbResume.verifyRequest(
      new Request('https://shop.example/api', {
        headers: { [X_SLIP_HEADER]: permitHeader, [X_PAYMENT_RESUME_HEADER]: resumeToken },
      }),
    );
    expect(resumedAgain.ok).toBe(false);
    if (!resumedAgain.ok) {
      expect(resumedAgain.response.status).toBe(409);
      expect(resumedAgain.response.headers.get(X_CRYPTOSLIP_ERROR_HEADER)).toBe('already_used');
      expect(resumedAgain.response.headers.get(X_PAYMENT_RECEIPT_HEADER)).toBeTruthy();
    }
  });

  it('D1–D3: fuzzes 500 hostile Node/Fetch/Hono requests (zero promise rejections, 405 on TRACE, D3 privacy headers, post-payment handler throw preserves receipt)', async () => {
    const rng = makeRng(0x2040f002);
    const errorsLogged: string[] = [];
    const pc: TollboothPublicClient = {
      getChainId: async () => 8453,
      getBlock: async () => ({ timestamp: BigInt(baseTs), number: blockNum }),
      readContract: async () => 0n,
      getTransactionReceipt: async () => ({ status: 'success', blockNumber: blockNum, logs: [] }),
    };

    const mw = withCryptoSlip({
      merchantAddress: merchant,
      asset: 'USDC',
      minNetAmount: 1_000_000n,
      merchantLabel: 'Café 🎉 日本語',
      publicClient: pc,
      onError: (_err, info) => errorsLogged.push(info.code),
    });

    const badHosts = ['a b', 'user@evil:99999', '[::1', 'shop.example\r\nEvil: 1', ''];
    const badProtos = ['http, https', 'javascript:', 'ftp', 'https'];
    const badPaths = ['/paid', '//evil.example/paid', '/\\evil', '/ok\x00null', 'no-slash'];
    const badMethods = ['GET', 'POST', 'TRACE', 'CONNECT', 'BREW'];
    const badSlips = [
      '{"kind":"combine","slipIds":5}',
      '{"kind":"combine","slipIds":["1","1"],"signatures":["0x11","0x22"]}',
      '{"kind":"split","slipId":1,"paymentAmount":"abc"}',
      'not-a-slip',
      'b64:!!!',
      '[]',
      '',
    ];

    for (let i = 0; i < 500; i++) {
      let sentStatus: number | null = null;
      let sentBody: unknown = null;
      const nodeRes = {
        statusCode: 200,
        setHeader: () => nodeRes,
        status: (code: number) => {
          sentStatus = code;
          return nodeRes;
        },
        json: (body: unknown) => {
          sentBody = body;
          return nodeRes;
        },
        end: (chunk?: string) => {
          sentBody = chunk;
          return nodeRes;
        },
      };
      const req = {
        method: badMethods[rng() % badMethods.length]!,
        url: badPaths[rng() % badPaths.length]!,
        headers: {
          host: badHosts[rng() % badHosts.length]!,
          'x-forwarded-proto': badProtos[rng() % badProtos.length]!,
          ...(rng() % 2 === 0 ? { 'x-slip': badSlips[rng() % badSlips.length]! } : {}),
        },
      };
      await mw(req, nodeRes, () => {});
      expect([400, 402, 405, 409, 500, 503]).toContain(sentStatus);
      expect(JSON.stringify(sentBody)).not.toContain('TypeError');
    }

    // Post-payment handler throw in wrapFetch & Hono preserves X-Payment-Receipt and D3 headers
    const txHash = keccak256(stringToHex('l3-handler-throw-tx'));
    const store = makeSharedStore(() => baseTs + 5);
    const directPc: TollboothPublicClient = {
      getChainId: async () => 8453,
      getBlock: async () => ({ timestamp: BigInt(baseTs), number: blockNum }),
      readContract: async () => 0n,
      getTransactionReceipt: async () => ({
        status: 'success',
        blockNumber: blockNum,
        transactionHash: txHash,
        logs: [
          {
            address: USDC_BASE_ADDRESS,
            topics: encodeEventTopics({
              abi: ERC20_PERMIT_EIP3009_ABI,
              eventName: 'Transfer',
              args: { from: claimAcct.address, to: merchant },
            }) as Hex[],
            data: encodeAbiParameters(parseAbiParameters('uint256'), [1_000_000n]),
          },
        ],
      }),
    };
    const throwingFetch = withCryptoSlip(
      {
        merchantAddress: merchant,
        asset: 'USDC',
        minNetAmount: 1_000_000n,
        publicClient: directPc,
        replayStore: store,
        nowSec: () => baseTs + 5,
      },
      async () => {
        throw new Error('SECRET_DB_PASSWORD_LEAK');
      },
    );
    const proof = await signPaymentProof(claimAcct, { merchant, txHash });
    const errRes = await throwingFetch(new Request('https://shop.example/api', { headers: proof }));
    expect(errRes.status).toBe(500);
    expect(errRes.headers.get(X_PAYMENT_RECEIPT_HEADER)).toBeTruthy();
    expect(errRes.headers.get('Cache-Control')).toBe('private, no-store');
    expect(errRes.headers.get('Vary')).toContain('X-Payment-Payer-Signature');
    expect(await errRes.text()).not.toContain('SECRET_DB_PASSWORD_LEAK');
  });

  it('D4 (F-RELAY-207, 219, 220, F-LOCK-204): enforces single refund per payment, on-chain lock verification, write-ahead hook & post-mint recovery error', async () => {
    const store = makeSharedStore(() => baseTs);
    const refundKey1 = generatePrivateKey();
    const refundAcct1 = privateKeyToAccount(refundKey1);
    const refundKey2 = generatePrivateKey();
    const refundAcct2 = privateKeyToAccount(refundKey2);

    const settlement: CryptoSlipSettlementContext = {
      receipt: {
        version: 1,
        chainId: 8453,
        vault: 'v33',
        vaultAddress: CANONICAL_VAULT_V33_ADDRESS,
        slipId: '10',
        txHash: keccak256(stringToHex('l4-settled-tx')),
        blockNumber: Number(blockNum),
        blockTimestamp: baseTs,
        settlementType: 'claim',
        asset: 'USDC',
        grossAmount: '1500000',
        feeAmount: '7500',
        netAmount: '1492500',
        recipient: merchant,
        builderCode: 'bc_ea68lz8s',
        issuedAt: '2026-11-27T00:00:00.000Z',
      },
      paymentKey: 'cs1:8453:0x1111111111111111111111111111111111111111111111111111111111111111:e0',
      confirmed: true,
      slipId: '10',
      txHash: keccak256(stringToHex('l4-settled-tx')),
      asset: 'USDC',
      vault: 'v33',
      grossAmount: 1_500_000n,
      feeAmount: 7_500n,
      netAmount: 1_492_500n,
      minNetAmountRequired: 1_000_000n,
      overpaidNetAmount: 492_500n,
    };

    const pc: TollboothPublicClient = {
      getChainId: async () => 8453,
      getBlock: async () => ({ timestamp: BigInt(baseTs) }),
      getTransactionReceipt: async () => ({ status: 'success', blockNumber: blockNum, logs: [] }),
      readContract: async ({ functionName, args }) => {
        if (functionName === 'slips') {
          const id = BigInt((args?.[0] as bigint) ?? 0n);
          if (id === 8001n) {
            // Valid No take-back refund slip
            return [
              USDC_BASE_ADDRESS,
              492_500n,
              BigInt(baseTs),
              NO_TAKE_BACK_LOCK,
              merchant,
              refundAcct1.address,
              SlipStatus.ACTIVE,
            ] as const;
          }
          if (id === 8002n) {
            // Revocable (lock=0n) slip — fails default NO_TAKE_BACK_LOCK (F-LOCK-204)!
            return [
              USDC_BASE_ADDRESS,
              492_500n,
              BigInt(baseTs),
              0n,
              merchant,
              refundAcct2.address,
              SlipStatus.ACTIVE,
            ] as const;
          }
        }
        throw new Error('unknown slip');
      },
    };

    // 1. Legacy v1 attachRefundSlipHeader options throw TollboothConfigError('REFUND_OPTIONS_REPLACED')
    await expect(
      attachRefundSlipHeader(Response.json({ ok: true }), {
        paidNetAmount: 1_000_000n,
        usedNetAmount: 100_000n,
        refundSlipUrl: 'https://slip.naraprotocol.io/#startapp=slip_1',
      }),
    ).rejects.toThrow(TollboothConfigError);

    // 2. F-LOCK-204: revocable slip #8002 rejected when default NO_TAKE_BACK_LOCK is expected
    const badLockRes = await issueRefundSlip({
      settlement,
      usedNetAmount: 1_000_000n,
      publicClient: pc,
      replayStore: store,
      source: { kind: 'premade', slipId: '8002', claimKey: refundKey2 },
      onRefundIssued: vi.fn(),
    });
    expect(badLockRes).toEqual({ issued: false, reason: 'slip_not_backed' });

    // 3. F-RELAY-220: premade hook throw returns hook_failed and releases leases cleanly
    const hookFailRes = await issueRefundSlip({
      settlement,
      usedNetAmount: 1_000_000n,
      publicClient: pc,
      replayStore: store,
      source: { kind: 'premade', slipId: '8001', claimKey: refundKey1 },
      onRefundIssued: async () => {
        throw new Error('disk full');
      },
    });
    expect(hookFailRes).toEqual({ issued: false, reason: 'hook_failed' });

    // 4. Default attachRefundSlipHeader hides X-Payment-Refund-Slip (O1) and sets Slip-Id + Amount + D3 headers
    const persisted: string[] = [];
    const resp = await attachRefundSlipHeader(Response.json({ ok: true }), {
      settlement,
      usedNetAmount: 1_000_000n,
      publicClient: pc,
      replayStore: store,
      source: { kind: 'premade', slipId: '8001', claimKey: refundKey1 },
      onRefundIssued: (r) => {
        persisted.push(r.slipUrl);
      },
    });
    expect(persisted).toHaveLength(1);
    expect(resp.headers.get(X_PAYMENT_REFUND_SLIP_ID_HEADER)).toBe('8001');
    expect(resp.headers.get(X_PAYMENT_REFUND_AMOUNT_HEADER)).toBe('492500');
    expect(resp.headers.get(X_PAYMENT_REFUND_SLIP_HEADER)).toBeNull();
    expect(resp.headers.get('Cache-Control')).toBe('private, no-store');

    // 5. F-RELAY-219: second refund for same settlement -> already_refunded
    const resp2 = await attachRefundSlipHeader(Response.json({ ok: true }), {
      settlement,
      usedNetAmount: 1_000_000n,
      publicClient: pc,
      replayStore: store,
      source: { kind: 'premade', slipId: '8001', claimKey: refundKey1 },
      onRefundIssued: vi.fn(),
    });
    expect(resp2.headers.get(X_PAYMENT_REFUND_STATUS_HEADER)).toBe('already_refunded');

    // 6. Same premade slip #8001 for a DIFFERENT payment -> slip_already_issued
    const otherSettlement = { ...settlement, paymentKey: `${settlement.paymentKey}:other` };
    const reuseSlipRes = await issueRefundSlip({
      settlement: otherSettlement,
      usedNetAmount: 1_000_000n,
      publicClient: pc,
      replayStore: store,
      source: { kind: 'premade', slipId: '8001', claimKey: refundKey1 },
      onRefundIssued: vi.fn(),
    });
    expect(reuseSlipRes).toEqual({ issued: false, reason: 'slip_already_issued' });

    // 7. Post-mint hook throw -> RefundMintRecoveryError with non-enumerable mintedDescriptor + pending refund lock
    const mintSettlement = { ...settlement, paymentKey: `${settlement.paymentKey}:mintrec` };
    let caught: unknown;
    try {
      await issueRefundSlip({
        settlement: mintSettlement,
        usedNetAmount: 1_000_000n,
        publicClient: pc,
        replayStore: store,
        refundLock: 0n,
        source: {
          kind: 'mint',
          mintRefundSlip: async () => ({ slipId: '8002', claimKey: refundKey2 }),
        },
        onRefundIssued: async () => {
          throw new Error('db write failed');
        },
      });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(RefundMintRecoveryError);
    const recErr = caught as RefundMintRecoveryError;
    // Non-enumerable: JSON.stringify does NOT leak claimKey!
    expect(JSON.stringify(recErr)).not.toContain(refundKey2.slice(2));
    expect(recErr.mintedDescriptor.slipId).toBe('8002');
    expect(recErr.mintedDescriptor.claimKey).toBe(refundKey2);
    // And paymentKey is now pending in store so a blind retry cannot double-mint!
    const retryAfterCrash = await issueRefundSlip({
      settlement: mintSettlement,
      usedNetAmount: 1_000_000n,
      publicClient: pc,
      replayStore: store,
      refundLock: 0n,
      source: {
        kind: 'mint',
        mintRefundSlip: async () => {
          throw new Error('must NOT mint a second time!');
        },
      },
      onRefundIssued: vi.fn(),
    });
    expect(retryAfterCrash).toEqual({ issued: false, reason: 'already_refunded' });

    // 8. Honest URL encoding for revocable 0n refund slip (NO _cl9999999999!)
    const revocableSettlement = { ...settlement, paymentKey: `${settlement.paymentKey}:revocable` };
    const revocableRes = await issueRefundSlip({
      settlement: revocableSettlement,
      usedNetAmount: 1_000_000n,
      publicClient: pc,
      replayStore: store,
      refundLock: 0n,
      source: { kind: 'premade', slipId: '8002', claimKey: refundKey2 },
      onRefundIssued: vi.fn(),
    });
    expect(revocableRes.issued).toBe(true);
    if (revocableRes.issued) {
      expect(revocableRes.refund.cancelLockedUntil).toBe(0n);
      expect(revocableRes.refund.slipUrl).not.toContain('_cl9999999999');
    }

    // 9. 3R m-2: Pre-validate refundTtlSec (NaN/Infinity), replayStore.{commit,release}, origin vs note error code, and malformed link key
    await expect(
      issueRefundSlip({
        settlement: { ...settlement, paymentKey: `${settlement.paymentKey}:nan-ttl` },
        usedNetAmount: 1_000_000n,
        publicClient: pc,
        replayStore: store,
        refundTtlSec: Number.NaN,
        source: { kind: 'mint', mintRefundSlip: vi.fn() },
        onRefundIssued: vi.fn(),
      }),
    ).rejects.toMatchObject({ code: 'REFUND_TTL_INVALID' });

    await expect(
      issueRefundSlip({
        settlement: { ...settlement, paymentKey: `${settlement.paymentKey}:bad-store` },
        usedNetAmount: 1_000_000n,
        publicClient: pc,
        replayStore: { scope: 'shared', tryAcquire: vi.fn() } as unknown as PaymentReplayStore,
        source: { kind: 'mint', mintRefundSlip: vi.fn() },
        onRefundIssued: vi.fn(),
      }),
    ).rejects.toMatchObject({ code: 'REPLAY_STORE_INVALID' });

    await expect(
      issueRefundSlip({
        settlement: { ...settlement, paymentKey: `${settlement.paymentKey}:http-origin` },
        usedNetAmount: 1_000_000n,
        publicClient: pc,
        replayStore: store,
        origin: 'http://localhost:3000',
        note: 'Valid refund note',
        source: { kind: 'mint', mintRefundSlip: vi.fn() },
        onRefundIssued: vi.fn(),
      }),
    ).rejects.toMatchObject({ code: 'ORIGIN_INVALID' });

    await expect(
      issueRefundSlip({
        settlement: { ...settlement, paymentKey: `${settlement.paymentKey}:zero-key-link` },
        usedNetAmount: 1_000_000n,
        publicClient: pc,
        replayStore: store,
        source: {
          kind: 'link',
          slipUrl: `https://slip.naraprotocol.io/#startapp=slip_8002_2_open_v33_k${'00'.repeat(32)}`,
        },
        onRefundIssued: vi.fn(),
      }),
    ).rejects.toMatchObject({ code: 'SOURCE_INVALID' });
  });

  it('3R regression (M-1, m-1, m-5, m-6, m-7): Node Vary preservation & string[] setHeader, >MAX_UINT256 0-RPC rejection, lost pending commit, vault validation, and duplicate Node headers', async () => {
    // m-6: createCryptoSlipTollbooth validates config.vault
    expect(() =>
      createCryptoSlipTollbooth({
        merchantAddress: merchant,
        asset: 'USDC',
        minNetAmount: 1_000_000n,
        vault: 'v2' as unknown as 'v33',
        publicClient: {
          getChainId: async () => 8453,
          getBlock: async () => ({ timestamp: BigInt(baseTs), number: blockNum }),
          readContract: async () => 0n,
          getTransactionReceipt: async () => ({ status: 'success', blockNumber: blockNum, logs: [] }),
        },
        replayStore: makeSharedStore(() => baseTs),
      }),
    ).toThrow(TollboothConfigError);

    // m-1: 78-digit deadline > MAX_UINT256 rejected with 0 RPC calls as 400 invalid_permit
    const rpcSpy = vi.fn(async () => 8453);
    const tbUint = createCryptoSlipTollbooth({
      merchantAddress: merchant,
      asset: 'USDC',
      minNetAmount: 1_000_000n,
      publicClient: {
        getChainId: rpcSpy,
        getBlock: async () => ({ timestamp: BigInt(baseTs), number: blockNum }),
        readContract: async () => 0n,
        getTransactionReceipt: async () => ({ status: 'success', blockNumber: blockNum, logs: [] }),
      },
      replayStore: makeSharedStore(() => baseTs),
    });
    const overUintRes = await tbUint.verifyRequest(
      new Request('https://shop.example/api', {
        headers: {
          [X_SLIP_HEADER]: JSON.stringify({
            kind: 'cash',
            vault: 'v33',
            slipId: '1',
            recipient: merchant,
            relayer: ZERO_ADDRESS,
            deadline: '9'.repeat(78),
            signature: `0x${'11'.repeat(65)}`,
          }),
        },
      }),
    );
    expect(overUintRes.ok).toBe(false);
    if (!overUintRes.ok) {
      expect(overUintRes.response.status).toBe(400);
      expect(overUintRes.response.headers.get(X_CRYPTOSLIP_ERROR_HEADER)).toBe('invalid_permit');
    }
    expect(rpcSpy).not.toHaveBeenCalled();

    // M-1 + m-7: Express/Node adapter preserves pre-existing Vary (including Vary: *),
    // handles downstream res.setHeader('Vary', string[]) without throwing, guards missing nodeRes on TollboothInputError,
    // and appends mixed-case duplicate Node headers instead of overwriting
    const txHash = keccak256(stringToHex('3r-node-vary-tx'));
    const claimKey = keccak256(stringToHex('3r-node-vary-key'));
    const claimAcct = privateKeyToAccount(claimKey);
    const gross = 1_010_000n;
    const net = 1_000_000n;
    const pcPaid: TollboothPublicClient = {
      getChainId: async () => 8453,
      getBlock: async () => ({ timestamp: BigInt(baseTs), number: blockNum }),
      readContract: async ({ functionName }) => {
        if (functionName === 'slips') {
          return [
            USDC_BASE_ADDRESS,
            gross,
            BigInt(baseTs - 20),
            NO_TAKE_BACK_LOCK,
            claimAcct.address,
            claimAcct.address,
            SlipStatus.CASHED,
          ] as const;
        }
        return 0n;
      },
      getTransactionReceipt: async () => ({
        status: 'success',
        blockNumber: blockNum,
        transactionHash: txHash,
        logs: [
          {
            address: CANONICAL_VAULT_V33_ADDRESS,
            topics: encodeEventTopics({
              abi: CRYPTO_SLIP_VAULT_V32_ABI,
              eventName: 'SlipCashed',
              args: { slipId: 77n, recipient: merchant, relayer: ZERO_ADDRESS },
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
        ],
      }),
    };

    const mwNode = withCryptoSlip({
      merchantAddress: merchant,
      asset: 'USDC',
      minNetAmount: net,
      publicClient: pcPaid,
      replayStore: makeSharedStore(() => baseTs),
      nowSec: () => baseTs + 5,
    });

    // Case 1: Pre-existing `Vary: Origin`, downstream calls `setHeader('Vary', ['Origin', 'Accept-Encoding'])`
    const headers1 = new Map<string, string | number | readonly string[]>([['vary', 'Origin']]);
    const res1 = {
      getHeader: (n: string) => headers1.get(n.toLowerCase()) as string | number | string[] | undefined,
      setHeader(n: string, v: string | number | readonly string[]) {
        headers1.set(n.toLowerCase(), v);
      },
      end: vi.fn(),
    };
    const proof1 = await signPaymentProof(claimAcct, { merchant, txHash });
    let nextCalled = false;
    await mwNode(
      { method: 'GET', url: '/paid', headers: proof1 },
      res1,
      () => {
        nextCalled = true;
        // Downstream Express middleware passes string[] to setHeader('Vary', ...)
        expect(() => res1.setHeader('Vary', ['Origin', 'Accept-Encoding'])).not.toThrow();
      },
    );
    expect(nextCalled).toBe(true);
    expect(String(headers1.get('vary'))).toContain('Origin');
    expect(String(headers1.get('vary'))).toContain('Accept-Encoding');
    expect(String(headers1.get('vary'))).toContain('X-Slip');

    // Case 2: Pre-existing `Vary: *` is NEVER narrowed
    const mwNodeStar = withCryptoSlip({
      merchantAddress: merchant,
      asset: 'USDC',
      minNetAmount: net,
      publicClient: pcPaid,
      replayStore: makeSharedStore(() => baseTs),
      nowSec: () => baseTs + 5,
    });
    const headersStar = new Map<string, string | number | readonly string[]>([['vary', '*']]);
    const resStar = {
      getHeader: (n: string) => headersStar.get(n.toLowerCase()) as string | number | string[] | undefined,
      setHeader(n: string, v: string | number | readonly string[]) {
        headersStar.set(n.toLowerCase(), v);
      },
      end: vi.fn(),
    };
    await mwNodeStar(
      { method: 'GET', url: '/paid', headers: proof1 },
      resStar,
      () => {
        resStar.setHeader('Vary', ['Accept-Encoding']);
      },
    );
    expect(headersStar.get('vary')).toBe('*');

    // Case 3: Missing/malformed nodeRes on TollboothInputError does NOT reject
    await expect(
      mwNode({ method: 'TRACE', url: '/paid', headers: {} }, undefined as unknown as Parameters<typeof mwNode>[1]),
    ).resolves.toBeUndefined();

    // Case 4 (m-7): Mixed-case duplicate X-Order-Id headers in custom Node mock fail closed (400 invalid_order_id)
    const mwNodeOrder = withCryptoSlip({
      merchantAddress: merchant,
      asset: 'USDC',
      minNetAmount: net,
      resolveOrderId: () => 'ord-a',
      publicClient: pcPaid,
      replayStore: makeSharedStore(() => baseTs),
      nowSec: () => baseTs + 5,
    });
    const dupHeaders = new Map<string, string | number | readonly string[]>();
    const dupRes = {
      statusCode: 200,
      setHeader(n: string, v: string | number | readonly string[]) {
        dupHeaders.set(n.toLowerCase(), v);
      },
      end: vi.fn(),
    };
    await mwNodeOrder(
      {
        method: 'GET',
        url: '/paid',
        headers: { 'X-Order-Id': 'ord-b', 'x-order-id': 'ord-a' },
      },
      dupRes,
    );
    expect(dupRes.statusCode).toBe(400);
    expect(dupHeaders.get(X_CRYPTOSLIP_ERROR_HEADER.toLowerCase())).toBe('invalid_order_id');

    // Case 5 (m-5): Lost pending commit (commit returns false) logs telemetry and omits dead resumeToken
    const lostCommitErrors: string[] = [];
    const baseStore = makeSharedStore(() => baseTs);
    const losingStore: PaymentReplayStore = {
      scope: 'shared',
      retainedSinceSec: baseTs - 60,
      tryAcquire: (k, o) => baseStore.tryAcquire(k, o),
      commit: async () => false,
      release: (k, l) => baseStore.release(k, l),
    };
    const deadline = BigInt(baseTs + 900);
    const signed = await signCashPermit(claimKey, {
      slipId: 88n,
      recipient: merchant,
      nonce: 0n,
      deadline,
      relayer: ZERO_ADDRESS,
      vault: 'v33',
    });
    const tbLost = createCryptoSlipTollbooth({
      merchantAddress: merchant,
      asset: 'USDC',
      minNetAmount: net,
      publicClient: {
        getChainId: async () => 8453,
        getBlock: async () => ({ timestamp: BigInt(baseTs), number: blockNum }),
        readContract: async ({ functionName }) => {
          if (functionName === 'slips') {
            return [
              USDC_BASE_ADDRESS,
              gross,
              BigInt(baseTs - 20),
              NO_TAKE_BACK_LOCK,
              claimAcct.address,
              claimAcct.address,
              SlipStatus.ACTIVE,
            ] as const;
          }
          return 0n;
        },
        getTransactionReceipt: async () => ({ status: 'success', blockNumber: blockNum, logs: [] }),
      },
      replayStore: losingStore,
      nowSec: () => baseTs,
      onError: (_e, info) => lostCommitErrors.push(info.code),
      settler: async () => {
        throw new Error('ambiguous timeout');
      },
    });
    const lostRes = await tbLost.verifyRequest(
      new Request('https://shop.example/api', {
        headers: {
          [X_SLIP_HEADER]: JSON.stringify({
            kind: 'cash',
            vault: 'v33',
            slipId: '88',
            recipient: merchant,
            relayer: ZERO_ADDRESS,
            deadline: deadline.toString(10),
            signature: signed.signature,
          }),
        },
      }),
    );
    expect(lostRes.ok).toBe(false);
    if (!lostRes.ok) {
      expect(lostRes.response.status).toBe(402);
      const body = (await lostRes.response.json()) as { resumeToken?: string };
      expect(body.resumeToken).toBeUndefined();
    }
    expect(lostCommitErrors).toContain('replay_store_pending_commit_lost');
  });
});
