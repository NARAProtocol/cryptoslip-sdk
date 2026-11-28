// Regression tests for fresh SDK attack review findings (fixes/group-1/review-sdk-attack.json):
// - Finding 1 (Major): postRelay allows bytes32 fields on /api/relay/mint and /api/relay/usdc-transfer,
//   while a refused slip secret throws RelayBodySecurityError and never falls through to paid tiers.
// - Finding 2 (Major): OperationOutcomeUnknownError reports definitePreBroadcast=false whenever
//   completedBatches is non-empty, exposes failedBatchDefinitePreBroadcast + deadline, and never says
//   "nothing was sent" when earlier batches moved money.
// - Finding 4 (Minor): a malformed '%' escape ("100%") in the same text cannot disable decoded checks.
// - Finding 6 (Minor): OperationOutcomeUnknownError / BatchPayoutIncompleteError scrub _z salts and code=.
import { describe, expect, it } from 'vitest';
import { randomBytes } from 'node:crypto';
import { generatePrivateKey } from 'viem/accounts';
import {
  containsClaimKey,
  containsClaimSecretText,
  formatClaimCode,
  generateClaimCode,
  generateCodeSalt,
  hexToBase64Url,
  parseSlipUrl,
  redactClaimSecretText,
  requiresFragmentOnlyTransport,
} from '../../link.js';
import {
  RelayBodySecurityError,
  RelayGatewayClient,
  executeGaslessTransport,
  type BaseCompatiblePublicClient,
} from '../../paymaster.js';
import { OperationOutcomeUnknownError } from '../../operations.js';
import { redactSecretsFromToolOutput } from '../../policy.js';

const GATEWAY = 'https://relay.example.test';
const randomBytes32 = (): `0x${string}` => `0x${randomBytes(32).toString('hex')}`;

describe('SDK attack review fixes (fixes/group-1/review-sdk-attack.json)', () => {
  it('Finding 1 (X1): postRelay accepts legitimate bytes32 nonce/r/s on /api/relay/mint and /api/relay/usdc-transfer', async () => {
    const sentPaths: string[] = [];
    const fetchFn: typeof fetch = (async (input) => {
      sentPaths.push(new URL(String(input)).pathname);
      return new Response(JSON.stringify({ ok: true, txHash: randomBytes32() }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }) as typeof fetch;

    const client = new RelayGatewayClient({ gatewayUrls: [GATEWAY], fetchFn });
    const nonce = randomBytes32();
    const r = randomBytes32();
    const s = randomBytes32();

    const mintRes = await client.postRelay('/api/relay/mint', { p: { nonce }, signature: '0x1234' });
    expect(mintRes.txHash).toMatch(/^0x[0-9a-f]{64}$/);

    const xferRes = await client.postRelay('/api/relay/usdc-transfer', { nonce, r, s, v: 27 });
    expect(xferRes.txHash).toMatch(/^0x[0-9a-f]{64}$/);
    expect(sentPaths).toEqual(['/api/relay/mint', '/api/relay/usdc-transfer']);
  });

  it('Finding 1: a refused slip secret in relayBody throws RelayBodySecurityError without falling through to paid tiers or counting as sent', async () => {
    const key = generatePrivateKey();
    const leakLink = `https://slip.naraprotocol.io/#slip_7_5_3&k=${hexToBase64Url(key)}`;
    let relayCalls = 0;
    let directCalls = 0;
    let attemptCount = 0;
    let notSentCount = 0;

    const relayClient = new RelayGatewayClient({
      gatewayUrls: [GATEWAY],
      fetchFn: (async () => {
        relayCalls += 1;
        return new Response(JSON.stringify({ ok: true, txHash: randomBytes32() }), { status: 200 });
      }) as typeof fetch,
    });

    const mockPublicClient = {
      getBalance: async () => 10n ** 18n,
      readContract: async () => 10_000_000n,
      getCode: async () => '0x',
      estimateGas: async () => 100_000n,
      getGasPrice: async () => 1_000_000n,
    } as unknown as BaseCompatiblePublicClient;

    let caught: unknown;
    try {
      await executeGaslessTransport({
        mode: 'human',
        relayClient,
        relayPath: '/api/relay/cash',
        relayBody: { note: leakLink },
        operationKind: 'claim',
        estimatedUsdMicro: 5_000_000n,
        calls: [{ to: '0x0000000000000000000000000000000000000001', data: '0x' }],
        publicClient: mockPublicClient,
        directBroadcast: async () => {
          directCalls += 1;
          return randomBytes32();
        },
        onSendAttempt: () => {
          attemptCount += 1;
        },
        onSendNotSent: () => {
          notSentCount += 1;
        },
      });
    } catch (err) {
      caught = err;
    }

    expect(caught).toBeInstanceOf(RelayBodySecurityError);
    expect(relayCalls).toBe(0);
    expect(directCalls).toBe(0);
    expect(attemptCount).toBe(notSentCount);
  });

  it('Finding 2 (X2/X5): OperationOutcomeUnknownError sets definitePreBroadcast=false when completedBatches is non-empty and records deadline', () => {
    const deadline = 1_900_000_000n;
    const err = new OperationOutcomeUnknownError({
      operation: 'combine',
      vault: 'v33',
      slipIds: [109n, 110n],
      newSigner: '0x0000000000000000000000000000000000000002',
      newPrivateKey: generatePrivateKey(),
      definitePreBroadcast: true,
      deadline,
      batchIndex: 1,
      batchCount: 2,
      completedBatches: [
        {
          bucketKey: 'unlocked',
          consumedSlipIds: [101n, 102n],
          txHash: randomBytes32(),
          changeSlipId: 201n,
          newChangeSigner: '0x0000000000000000000000000000000000000003',
          paymentAmount: 0n,
          expectedChangeAmount: 5_000_000n,
          transportTier: 'relay',
        },
      ],
      cause: new Error('disk full'),
    });

    expect(err.definitePreBroadcast).toBe(false);
    expect(err.failedBatchDefinitePreBroadcast).toBe(true);
    expect(err.deadline).toBe(deadline);
    expect(err.message).toContain('earlier batches already moved money on chain');
    expect(err.message).not.toMatch(/;\s*nothing was sent\./i);

    const json = err.toJSON();
    expect(json.definitePreBroadcast).toBe(false);
    expect(json.failedBatchDefinitePreBroadcast).toBe(true);
    expect(json.deadline).toBe(deadline.toString());
  });

  it('Finding 4 (X3): stray "100%" next to a percent-encoded compact key does not disable decoded checks or redaction', async () => {
    const key = generatePrivateKey();
    const compactKey = hexToBase64Url(key);
    const encodedNameLink = `https://slip.naraprotocol.io/#slip_7_5_3&%6B=${compactKey}`;
    const withStrayPercent = `${encodedNameLink} 100% sure`;

    // Sanity: parser recovers the compact key from the encoded form
    const parsed = parseSlipUrl(encodedNameLink);
    expect(parsed?.claimKey?.toLowerCase()).toBe(key.toLowerCase());

    expect(containsClaimKey(withStrayPercent)).toBe(true);
    expect(containsClaimSecretText(withStrayPercent)).toBe(true);
    expect(requiresFragmentOnlyTransport(withStrayPercent)).toBe(true);

    const redacted = redactSecretsFromToolOutput({ text: withStrayPercent });
    expect(redacted.text).not.toContain(compactKey);

    let fetchCalls = 0;
    const client = new RelayGatewayClient({
      gatewayUrls: [GATEWAY],
      fetchFn: (async () => {
        fetchCalls += 1;
        return new Response('{}', { status: 200 });
      }) as typeof fetch,
    });
    await expect(client.postRelay('/api/relay/cash', { note: withStrayPercent })).rejects.toBeInstanceOf(
      RelayBodySecurityError,
    );
    expect(fetchCalls).toBe(0);
  });

  it('Finding 6 (X7): OperationOutcomeUnknownError scrubs _z salt and code= from cause text', () => {
    const salt = generateCodeSalt();
    const code = formatClaimCode(generateClaimCode());
    const causeText = `failed saving https://slip.naraprotocol.io/#startapp=slip_7_5_code_v33_z${salt}&code=${code}`;
    const err = new OperationOutcomeUnknownError({
      operation: 'keep',
      vault: 'v33',
      slipIds: [7n],
      newSigner: '0x0000000000000000000000000000000000000004',
      newPrivateKey: generatePrivateKey(),
      definitePreBroadcast: false,
      deadline: 1_900_000_000n,
      cause: new Error(causeText),
    });

    expect(err.message).not.toContain(salt);
    expect(err.message).not.toContain(code);
    expect(redactClaimSecretText(causeText)).not.toContain(salt);
    expect(redactClaimSecretText(causeText)).not.toContain(code);
  });
});
