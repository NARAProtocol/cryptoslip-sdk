// Route & security regression tests for F-CLIENT-210 (run sdk-mcp-2026-11-22, fix group 1, lane E).
// Covers every open MCP route of F-CLIENT-210 (routes 1, 2, 3, 4, 13, 14, 15, 16, 17, 22, 23),
// negative secret-scrubbing checks alongside named public values, code-mode batch outbound links,
// and a static source scan proving publicHexValues is never populated from state files, env, or keys.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  keccak256,
  stringToHex,
  WaitForTransactionReceiptTimeoutError,
  type Hex,
  type PublicClient,
} from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import {
  BatchPayoutIncompleteError,
  BatchValidationError,
  CANONICAL_VAULT_V33_ADDRESS,
  PAYMENT_RECEIPT_CSV_HEADER,
  PaymasterPendingError,
  ZERO_ADDRESS,
  encodeSlipUrl,
  verifyPaymentReceiptSignature,
  type PaymentReceiptBundleV1,
  type SdkAssetSymbol,
} from '@cryptoslip/sdk';
import {
  PocketSlipError,
  PocketSlipVault,
  formatRedactedErrorMessage,
} from '../../pocketSlip.js';
import { formatErrorResult, startCryptoSlipStdioServer } from '../../server.js';

const tempDirs: string[] = [];
const makeTempDir = (prefix: string): string => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
};

afterEach(() => {
  for (const d of tempDirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});

function hashOf(label: string): Hex {
  return keccak256(stringToHex(label));
}

function makeReceiptVault(extra: Partial<ConstructorParameters<typeof PocketSlipVault>[0]> = {}) {
  const operatorPrivateKey = generatePrivateKey();
  return {
    operatorPrivateKey,
    vault: new PocketSlipVault({
      stateFilePath: null,
      operatorPrivateKey,
      isContainer: false,
      ...extra,
    }),
  };
}

describe('F-CLIENT-210 MCP routes: public hashes reach the model, secrets still do not', () => {
  it('F-CLIENT-210 routes 1, 2, 3, 4: receipt export keeps txHash, 64-hex orderId and 64-hex merchantLabel intact in bundle, CSV, and HTML and preserves EIP-712 signature', async () => {
    const { vault, operatorPrivateKey } = makeReceiptVault();
    const txHash = hashOf('f210-r1-4-tx');
    const orderId64 = hashOf('f210-r3-order-id');
    const merchantHexNo0x = hashOf('f210-r3-merchant').slice(2);
    const recipient = privateKeyToAccount(generatePrivateKey()).address;

    const out = await vault.verifyOrExportReceipt({
      action: 'export',
      receiptInput: {
        slipId: '902',
        txHash,
        blockNumber: 28_500_020,
        blockTimestamp: 1_795_000_300,
        settlementType: 'split_pay',
        asset: 'USDC',
        grossAmount: '2500000',
        feeAmount: '12500',
        netAmount: '2487500',
        recipient,
        orderId: orderId64,
        merchantLabel: merchantHexNo0x,
      },
      signWithOperatorKey: true,
      includeCsv: true,
      includeHtml: true,
    });

    const bundle = out.bundle as PaymentReceiptBundleV1;
    const csvRow = out.csvRow as string;
    const html = out.html as string;

    // Route 3: signed bundle fields survive and signature still verifies!
    expect(bundle.txHash).toBe(txHash.toLowerCase());
    expect(bundle.orderId).toBe(orderId64);
    expect(bundle.merchantLabel).toBe(merchantHexNo0x);
    expect(await verifyPaymentReceiptSignature(bundle)).toBe(true);

    // Route 1 & 4: CSV keeps both txHash and 64-hex orderId without redaction markers
    const cols = PAYMENT_RECEIPT_CSV_HEADER.split(',');
    const cells = csvRow.split(',').map((c) => c.replace(/^"|"$/g, ''));
    expect(cells[cols.indexOf('TxHash')]?.toLowerCase()).toBe(txHash.toLowerCase());
    expect(cells[cols.indexOf('OrderId')]?.toLowerCase()).toBe(orderId64.toLowerCase());
    expect(csvRow).not.toContain('[REDACTED_SECRET]');

    // Route 2 & 4: HTML keeps full txHash in Transaction title and 64-hex orderId
    expect(html.toLowerCase()).toContain(txHash.toLowerCase());
    expect(html.toLowerCase()).toContain(orderId64.toLowerCase());
    expect(html).not.toContain('[REDACTED_SECRET]');

    // Negative check: operatorPrivateKey never leaks into output
    expect(JSON.stringify(out).toLowerCase()).not.toContain(operatorPrivateKey.slice(2).toLowerCase());
  });

  it('F-CLIENT-210 routes 1-4 negative: a secret claim key or code salt inside receipt fields is still scrubbed even next to a valid public txHash', async () => {
    const { vault } = makeReceiptVault();
    const txHash = hashOf('f210-neg-tx');
    const leakedClaimKey = generatePrivateKey();
    const recipient = privateKeyToAccount(generatePrivateKey()).address;

    const out = await vault.verifyOrExportReceipt({
      action: 'export',
      receiptInput: {
        slipId: '903',
        txHash,
        blockNumber: 28_500_021,
        blockTimestamp: 1_795_000_301,
        settlementType: 'split_pay',
        asset: 'USDC',
        grossAmount: '1000000',
        feeAmount: '0',
        netAmount: '1000000',
        recipient,
        merchantLabel: 'Demo',
        // A key in a key position (_k<hex>) MUST still be redacted even if the caller passed it!
        orderId: `slip_1_v33_k${leakedClaimKey.slice(2)}`,
      },
      includeCsv: true,
      includeHtml: true,
    });

    const serialized = JSON.stringify(out);
    expect(serialized.toLowerCase()).toContain(txHash.toLowerCase());
    expect(serialized.toLowerCase()).not.toContain(leakedClaimKey.slice(2).toLowerCase());
    expect(serialized).toContain('[REDACTED_CLAIM_KEY]');
  });

  it('F-CLIENT-210 route 13: batch_payout preserves caller 64-hex note/recipientRef and code-mode telegramUrl/payload while still scrubbing an adjacent secret key', async () => {
    const dir = makeTempDir('f210-r13-');
    const stateFilePath = path.join(dir, 'pocket-state.json');
    const txHash = hashOf('f210-r13-batch-tx');
    const orderRef64 = hashOf('f210-r13-order-ref');
    const noteHex64 = hashOf('f210-r13-note').slice(2);
    const leakedKey = generatePrivateKey();
    const claimKey = generatePrivateKey();
    const claimSigner = privateKeyToAccount(claimKey).address;
    const codeSalt = 'a1b2c3d4e5f60718293a4b5c6d7e8f90';
    const encoded = encodeSlipUrl({
      id: '910',
      amount: 1,
      asset: 'USDC',
      vault: 'v33',
      mode: 'code',
      claimKey,
      codeSalt,
    });

    const mockPublicClient = {
      getBlock: async () => ({ timestamp: 1_795_000_100n, number: 28_500_000n }),
      getCode: async () => '0x',
      readContract: async () => 0n,
    } as unknown as PublicClient;

    const vault = new PocketSlipVault({
      stateFilePath,
      operatorPrivateKey: generatePrivateKey(),
      publicClient: mockPublicClient,
      isContainer: false,
      policy: { allowOutboundSlipLinks: true, maxPerCallUsdMicro: 50_000_000n, maxDailyUsdMicro: 500_000_000n },
      customBatchExecutor: async () => ({
        prepared: {
          vault: 'v33',
          vaultAddress: CANONICAL_VAULT_V33_ADDRESS,
          creator: claimSigner,
          slips: [],
          transactions: [],
        } as never,
        txHashes: [txHash],
        mintedSlips: [
          {
            index: 0,
            slipId: '910',
            txHash,
            blockNumber: 28_500_010,
            vault: 'v33',
            vaultAddress: CANONICAL_VAULT_V33_ADDRESS,
            creator: claimSigner,
            asset: 'USDC',
            grossAmountUnits: '1000000',
            guaranteedNetClaimUnits: '995000',
            humanAmount: 1,
            mode: 'code',
            cancelLockedUntil: 9_999_999_999,
            claimSigner,
            payload: encoded.payload,
            url: encoded.webUrl,
            sovereignUrl: encoded.sovereignUrl,
            telegramUrl: encoded.telegramUrl,
            note: `ref ${noteHex64} leaked ${leakedKey}`,
            recipientRef: orderRef64,
          },
        ],
        csv: `0,${txHash},${encoded.webUrl}`,
        json: '[]',
      }),
    });

    const res = await vault.batchPayout({
      items: [
        {
          amount: '1',
          asset: 'USDC',
          mode: 'code',
          noTakeBack: true,
          note: `ref ${noteHex64}`,
          recipientRef: orderRef64,
        },
      ],
      format: 'both',
      idempotencyKey: 'f210-r13-key',
    });

    const rec = res.outboundLinks?.[0];
    expect(rec).toBeDefined();
    expect(rec!.txHash).toBe(txHash);
    expect(rec!.recipientRef).toBe(orderRef64);
    expect(rec!.note).toContain(noteHex64);
    // An injected secret key that the caller did NOT pass is scrubbed!
    expect(rec!.note).not.toContain(leakedKey.slice(2));
    expect(rec!.note).toContain('[REDACTED_SECRET]');
    // Outbound code-mode link fields telegramUrl and payload keep their _z salt intact!
    expect(rec!.payload).toBe(encoded.payload);
    expect(rec!.telegramUrl).toBe(encoded.telegramUrl);
    expect(rec!.payload).not.toContain('[REDACTED_SALT]');
    expect(rec!.telegramUrl).not.toContain('[REDACTED_SALT]');
  });

  it('F-CLIENT-210 routes 14 and 15: formatErrorResult keeps txHash on batch revert, receipt parse error, PAYOUT_INCOMPLETE, and viem timeout while still scrubbing adjacent secrets', () => {
    const revertHash = hashOf('f210-r14-revert');
    const parseHash = hashOf('f210-r14-parse');
    const timeoutHash = hashOf('f210-r15-timeout');
    const incompleteHash = hashOf('f210-r14-incomplete');
    const secretKey = generatePrivateKey();

    // Route 14a: batch revert message
    const r1 = JSON.parse(
      formatErrorResult(new BatchValidationError(`Batch transaction ${revertHash} reverted on Base. secret=${secretKey}`)).content[0]!.text,
    ) as { error: string; txHash?: string };
    expect(r1.txHash).toBe(revertHash);
    expect(r1.error).toContain(revertHash);
    expect(r1.error).not.toContain(secretKey.slice(2));
    expect(r1.error).toContain('[REDACTED_SECRET]');

    // Route 14b: parse reverted tx message
    const r2 = JSON.parse(
      formatErrorResult(new BatchValidationError(`Cannot parse minted slips from reverted transaction ${parseHash}.`)).content[0]!.text,
    ) as { error: string; txHash?: string };
    expect(r2.txHash).toBe(parseHash);
    expect(r2.error).toContain(parseHash);

    // Route 14c: PAYOUT_INCOMPLETE carrying non-enumerable txHashes
    const incompleteErr = new PocketSlipError('PAYOUT_INCOMPLETE: sent 1 tx', 'PAYOUT_INCOMPLETE', {
      txHashes: [incompleteHash],
    });
    expect(JSON.stringify(incompleteErr)).not.toContain(incompleteHash.slice(2));
    const r3 = JSON.parse(formatErrorResult(incompleteErr).content[0]!.text) as { error: string; txHash?: string };
    expect(r3.txHash).toBe(incompleteHash);
    expect(r3.error).toContain(incompleteHash);

    // Route 15: viem WaitForTransactionReceiptTimeoutError
    const timeoutErr = new WaitForTransactionReceiptTimeoutError({ hash: timeoutHash });
    const r4 = JSON.parse(formatErrorResult(timeoutErr).content[0]!.text) as { error: string; txHash?: string };
    expect(r4.txHash).toBe(timeoutHash);
    expect(r4.error).toContain(timeoutHash);

    // Route 15 wrapped inside BatchPayoutIncompleteError
    const wrapped = new BatchPayoutIncompleteError({
      prepared: {
        vault: 'v33',
        vaultAddress: CANONICAL_VAULT_V33_ADDRESS,
        creator: ZERO_ADDRESS,
        slips: [],
        transactions: [],
      } as never,
      txHashes: [timeoutHash],
      receipts: [],
      mintedSlips: [],
      failedTransactionIndex: 0,
      cause: timeoutErr,
    });
    const r5 = JSON.parse(formatErrorResult(wrapped).content[0]!.text) as { error: string; txHash?: string };
    expect(r5.txHash).toBe(timeoutHash);
    expect(r5.error).toContain(timeoutHash);
  });

  it('F-CLIENT-210 route 16: SPLIT_CONFIRMATION_PENDING and PaymasterPendingError reach the model with their txHash / userOpHash while scrubbing adjacent secrets', () => {
    const splitHash = hashOf('f210-r16-split');
    const userOpHash = hashOf('f210-r16-userop');
    const secretKey = generatePrivateKey();

    // SPLIT_CONFIRMATION_PENDING
    const splitErr = new PocketSlipError(
      `Split broadcast (${splitHash}) is still awaiting Base confirmation; pendingTransition journal preserved. leaked=${secretKey}`,
      'SPLIT_CONFIRMATION_PENDING',
      { txHash: splitHash },
    );
    const outSplit = JSON.parse(formatErrorResult(splitErr).content[0]!.text) as {
      errorCode: string;
      error: string;
      txHash?: string;
    };
    expect(outSplit.errorCode).toBe('SPLIT_CONFIRMATION_PENDING');
    expect(outSplit.txHash).toBe(splitHash);
    expect(outSplit.error).toContain(splitHash);
    expect(outSplit.error).not.toContain(secretKey.slice(2));

    // PaymasterPendingError (has userOpHash property, fixed message without hash)
    const pmErr = new PaymasterPendingError(userOpHash, 'https://bundler.invalid/rpc');
    const outPm = JSON.parse(formatErrorResult(pmErr).content[0]!.text) as {
      error: string;
      userOpHash?: string;
    };
    expect(outPm.userOpHash).toBe(userOpHash);
    expect(outPm.error).toContain(userOpHash);
  });

  it('F-CLIENT-210 route 17: stderr boot rotation warning and formatRedactedErrorMessage keep txHash / userOpHash and scrub secrets', async () => {
    const txHash = hashOf('f210-r17-boot-tx');
    const userOpHash = hashOf('f210-r17-boot-uo');
    const secretKey = generatePrivateKey();

    // Direct formatRedactedErrorMessage check (used by both server.ts boot warning and cli.ts fatal stderr)
    const bootPm = formatRedactedErrorMessage(new PaymasterPendingError(userOpHash, 'https://bundler.invalid'));
    expect(bootPm.userOpHash).toBe(userOpHash);
    expect(bootPm.message).toContain(userOpHash);

    const bootTimeout = formatRedactedErrorMessage(
      new Error(`Timed out while waiting for transaction with hash "${txHash}" to be confirmed. key=${secretKey} code=ABCD-EFGH-IJKL`),
    );
    expect(bootTimeout.txHash).toBe(txHash);
    expect(bootTimeout.message).toContain(txHash);
    expect(bootTimeout.message).not.toContain(secretKey.slice(2));
    expect(bootTimeout.message).not.toContain('ABCD-EFGH-IJKL');

    // Exercise actual startCryptoSlipStdioServer boot rotation warning stderr path
    const writes: string[] = [];
    const stderrSpy = vi.spyOn(process.stderr, 'write').mockImplementation(((chunk: string | Uint8Array) => {
      writes.push(typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8'));
      return true;
    }) as typeof process.stderr.write);

    try {
      const fakeVault = {
        stateFilePath: null,
        bootAndRotate: async () => {
          throw new PocketSlipError(
            `Boot keep pending for tx ${txHash} (secret=${secretKey})`,
            'BOOT_PENDING',
            { txHash },
          );
        },
      } as unknown as PocketSlipVault;

      const { transport } = await startCryptoSlipStdioServer({
        vault: fakeVault,
        vaultConfig: { slipUrl: 'https://slip.naraprotocol.io/#startapp=slip_1_v33' },
      });
      await transport.close();
    } finally {
      stderrSpy.mockRestore();
    }

    const joined = writes.join('');
    expect(joined).toContain('Boot rotation warning:');
    expect(joined).toContain(txHash);
    expect(joined).not.toContain(secretKey.slice(2));
    expect(joined).toContain('[REDACTED_SECRET]');
  });

  it('F-CLIENT-210 routes 22 and 23: receipt export preserves txHash across all 4 assets (USDC, cbBTC, ETH, NARA) and regardless of allowOutboundSlipLink', async () => {
    const assets: SdkAssetSymbol[] = ['USDC', 'cbBTC', 'ETH', 'NARA'];
    const recipient = privateKeyToAccount(generatePrivateKey()).address;

    for (const allowOutboundSlipLinks of [false, true]) {
      const { vault } = makeReceiptVault({ policy: { allowOutboundSlipLinks } });
      for (const asset of assets) {
        const txHash = hashOf(`f210-r22-${asset}-${allowOutboundSlipLinks}`);
        const out = await vault.verifyOrExportReceipt({
          action: 'export',
          receiptInput: {
            slipId: '920',
            txHash,
            blockNumber: 28_500_030,
            blockTimestamp: 1_795_000_400,
            settlementType: 'mint',
            asset,
            grossAmount: '1000000',
            feeAmount: '0',
            netAmount: '1000000',
            recipient,
            merchantLabel: `${asset} Merchant`,
          },
          includeCsv: true,
          includeHtml: true,
        });
        expect((out.csvRow as string).toLowerCase()).toContain(txHash.toLowerCase());
        expect((out.html as string).toLowerCase()).toContain(txHash.toLowerCase());
        expect(out.csvRow as string).not.toContain('[REDACTED_SECRET]');
        expect(out.html as string).not.toContain('[REDACTED_SECRET]');
      }
    }
  });

  it('F-CLIENT-210 static source scan: publicHexValues is never populated from state files, process.env, or private key fields', () => {
    const testDir = path.dirname(fileURLToPath(import.meta.url));
    const srcDir = path.resolve(testDir, '../..');
    const files = ['pocketSlip.ts', 'server.ts', 'cli.ts'];

    // Extract every expression that passes publicHexValues or builds callerPublicHexValues / receiptPublicHexValues
    const forbiddenSourceTokens = [
      /\bprocess\.env\b/,
      /\boperatorPrivateKey\b/,
      /\bactiveClaimPrivateKey\b/,
      /\bcandidatePrivateKey\b/,
      /\bclaimPrivateKey\b/,
      /\bpersisted\b/,
      /\bpendingMints\b/,
      /\breplay\.entries\b/,
      /\breadFileSync\b/,
    ];

    let publicHexSites = 0;
    for (const file of files) {
      const text = fs.readFileSync(path.join(srcDir, file), 'utf8');
      const lines = text.split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        if (!/publicHexValues|extractCallerPublicHexTokens|extractErrorPublicHashes/.test(lines[i]!)) continue;
        // Skip comments and function declarations/imports
        const trimmed = lines[i]!.trim();
        if (trimmed.startsWith('*') || trimmed.startsWith('//') || trimmed.startsWith('import ')) continue;
        publicHexSites++;
        // Check a 8-line window around every publicHexValues call site (ignoring comment lines)
        const windowCode = lines
          .slice(Math.max(0, i - 1), Math.min(lines.length, i + 7))
          .filter((l) => !/^\s*(?:\/\/|\*)/.test(l))
          .join('\n');
        for (const forbidden of forbiddenSourceTokens) {
          expect(
            windowCode,
            `${file}:${i + 1} must never feed ${forbidden.source} into publicHexValues`,
          ).not.toMatch(forbidden);
        }
      }
    }

    expect(publicHexSites).toBeGreaterThanOrEqual(4);
  });

  it('F-CLIENT-210 regression: >64-char hex merchantLabel truncated to 64 hex keeps valid EIP-712 signature and MCP schemas accept 66-char 0x order hashes', async () => {
    const { vault } = makeReceiptVault();
    const txHash = hashOf('f210-trunc-label');
    const longHexLabel = `${'ab'.repeat(34)}`; // 68 hex chars -> sanitizeReceiptLabel truncates to exact 64 hex
    const out = await vault.verifyOrExportReceipt({
      action: 'export',
      receiptInput: {
        settlementType: 'claim',
        vault: 'v33',
        slipId: '77',
        txHash,
        blockNumber: 30_000_077,
        blockTimestamp: 1_795_400_077,
        asset: 'USDC',
        grossAmount: '1000000',
        feeAmount: '5000',
        netAmount: '995000',
        recipient: '0x2222222222222222222222222222222222222222',
        merchantLabel: longHexLabel,
      },
      signWithOperatorKey: true,
    });
    const bundle = out.bundle as PaymentReceiptBundleV1;
    expect(bundle.merchantLabel).toBe(longHexLabel.slice(0, 64));
    expect(await verifyPaymentReceiptSignature(bundle)).toBe(true);

    // Server Zod schemas must allow 66-char 0x-prefixed 32-byte hashes on recipientLabel & recipientRef
    const testDir = path.dirname(fileURLToPath(import.meta.url));
    const serverSrc = fs.readFileSync(path.resolve(testDir, '../../server.ts'), 'utf8');
    expect(serverSrc).toContain('recipientLabel: z.string().max(128).optional()');
    expect(serverSrc).toContain('recipientRef: z.string().max(128).optional()');
  });
});
