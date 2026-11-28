# `@cryptoslip/sdk` — Official TypeScript SDK for CryptoSLIP V3.2

Zero-bloat, non-custodial TypeScript SDK for **CryptoSLIP Protocol V3.2** on **Base Mainnet (`8453`)**.

Built on `viem` v2, `@noble/curves`, `@noble/hashes`, and `scrypt-js` with native Node.js 22+ ESM subpath exports, zero DOM dependencies, and full tree-shaking across Workers, backends, CLIs, and autonomous agents.

## Protocol Architecture & Canonical Addresses (`Base 8453`)

| Component | Address / Identifier | Notes |
| :--- | :--- | :--- |
| **`CryptoSlipVaultV32` (`v33`)** | `0x3f80aa68Fb4834d6E119EE1cf932C14419Cf63EB` | Active micro-minimum issuance vault (`ISSUE_VAULT = 'v33'`) |
| **`CryptoSlipNFTV32` (`v33`)** | `0x356a701DABDeabe61F7Fc79D730617CEcbd7B94f` | Transferable 1-of-1 Raden/Nacre position NFT |
| **`CryptoSlipTradeRouterV32` (`v33`)** | `0x2069CA17D45d3421D28f15F20262575333CECF51` | Slip-to-slip swaps & atomic P2P barter |
| **`NARALiquidityHookV5`** | `0x07d8F2Dfd121B10dE3176DeAb6A8C0eaa2646aCC` | Mandatory Uniswap V4 Hook for 100% of `NARA` legs |
| **Circle `TokenPaymasterV08`** | `0x0578cFB241215b77442a541325d6A4E6dFE700Ec` | Self-funded `USDC` network fee settlement (`EntryPoint v0.8`) |
| **Base Builder Code (`ERC-8021`)** | `bc_ea68lz8s` | Appended automatically via `appendBuilderCodeSuffix` |

### Supported Assets, Micro-Minimums & Fee Schedule (`v33`)

- **Assets & `v33` Minimums:** `USDC` (`0.10 USDC` / `100_000n`), `cbBTC` (`100 sats` / `100n`), `ETH` (`0.000001 ETH` / `10^12` wei), `NARA` (`0.000001 NARA` / `10^12` wei).
- **Fee Schedule:** `0%` on slip creation, `0%` on 1st `Keep in Slips` (`keepSlip`), `0%` on direct creator reclaim (`refundSlipDirect`), and `0.50%` (`FEE_BPS = 50n`, ceiling-rounded) on claim to external wallet, 2nd+ re-transfer, split, or combine.
- **Partner `50/50` Referral Revenue Share:** When a partner wallet creates payout slips (`creator = partnerWallet`), recipients who claim to their wallet bind `referrerOf[recipient] = partnerWallet` permanently on-chain, streaming **`0.25%` of lifetime settlement volume** in `USDC`, `cbBTC`, `ETH`, and `NARA` to the partner.
- **Perpetual Validity:** Slips never carry an end date; they remain active on Base until claimed, kept, or reclaimed (unless created with `No take-back` `9_999_999_999n`).

---

## Installation & Subpath Exports

```bash
npm install @cryptoslip/sdk viem
```

Import from the root barrel or individual tree-shakeable subpaths:

```ts
import { ISSUE_VAULT, grossUpForExactNet } from '@cryptoslip/sdk/constants';
import { CRYPTO_SLIP_VAULT_V32_ABI } from '@cryptoslip/sdk/abi';
import { encodeSlipUrl, parseSlipUrl } from '@cryptoslip/sdk/link';
import { toSlipSigner, createSlipSignerFromKey } from '@cryptoslip/sdk/permits';
import { prepareBatchPayoutSlips, executeBatchPayoutSlips } from '@cryptoslip/sdk/batch';
import { keepSlip, claimSlip, splitAndPay, combineSlips } from '@cryptoslip/sdk/operations';
import { RelayGatewayClient } from '@cryptoslip/sdk/paymaster';
import { encryptVoiceEnvelope, uploadBurnOnPlayVoice } from '@cryptoslip/sdk/voice';
import { createInMemoryPaymentReplayStore } from '@cryptoslip/sdk/replayStore';
import { createSignedPaymentReceipt, issueVerifiedPaymentReceipt, verifyPaymentReceiptOnChain, redeemPaymentReceipt } from '@cryptoslip/sdk/receipts';
import { withCryptoSlip, issueRefundSlip, signPaymentProof } from '@cryptoslip/sdk/middleware';
import { BoundedAgentPolicy, createPolicyGuardedSigner } from '@cryptoslip/sdk/policy';
import { scanPocketSlipsFromChain, findActiveSlipByClaimSigner } from '@cryptoslip/sdk/recovery';
```

---

## 5 Copy-Paste Integration Recipes

### 1. 500-Slip 1-Transaction `Multicall3` Batch Payouts

Create up to `500` non-custodial `USDC` or `cbBTC` payout links in **one Base transaction** using offline EIP-3009 `ReceiveWithAuthorization` + `MintPermit` (`relayer = address(0)`). Preserves `creator = partnerWallet` on every slip so your platform earns `0.25%` lifetime referral rewards when recipients claim.

Each slip's claim key (or claim code) is made on your machine and is the only way to claim that slip, so the recipe stores every key **before** the first transaction is sent (`onBeforeBroadcast`). If anything fails after a send, the error is a `BatchPayoutIncompleteError` that still carries every prepared slip; never retry without storing them first.

```ts
import { closeSync, fsyncSync, openSync, writeSync } from 'node:fs';
import { createPublicClient, createWalletClient, http } from 'viem';
import { base } from 'viem/chains';
import { privateKeyToAccount } from 'viem/accounts';
import { BatchPayoutIncompleteError, executeBatchPayoutSlips } from '@cryptoslip/sdk/batch';

// Write-ahead store for slip keys: one JSON line per call, flushed to disk before anything is sent.
// Use your own secrets store or database instead if you have one; it must survive a crash or restart.
function saveSlipKeys(record: unknown): void {
  const fd = openSync('./slip-keys.jsonl', 'a', 0o600);
  try {
    writeSync(fd, JSON.stringify(record, (_k, v) => (typeof v === 'bigint' ? v.toString() : v)) + '\n');
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

const partnerSigner = privateKeyToAccount(process.env.PARTNER_SIGNER_KEY as `0x${string}`);
const publicClient = createPublicClient({ chain: base, transport: http('https://mainnet.base.org') });
const walletClient = createWalletClient({
  account: partnerSigner,
  chain: base,
  transport: http('https://mainnet.base.org'),
});

const payouts = Array.from({ length: 500 }, (_, i) => ({
  amount: 5_000_000n, // 5.00 USDC (6 decimals)
  asset: 'USDC' as const,
  noTakeBack: true, // Irrevocable 9_999_999_999n finality for instant winner confidence
  grossUpForExitFee: true, // Recipient nets >= 5.00 USDC even if claiming directly to an external wallet
  note: `Tournament #42 Prize #${i + 1}`,
}));

try {
  const result = await executeBatchPayoutSlips({
    publicClient,
    walletClient,
    signer: partnerSigner,
    items: payouts,
    // Called once, after the checks that need no send and before the first transaction. If it throws, nothing is sent.
    onBeforeBroadcast: (prepared) => saveSlipKeys({ kind: 'payout', creator: prepared.creator, slips: prepared.slips }),
  });
  console.log(`Minted ${result.mintedSlips.length} slips in tx:`, result.txHashes);
  // Deliver result.mintedSlips[i].url ('https://slip.naraprotocol.io/#startapp=slip_...') via private DM!
} catch (err) {
  if (err instanceof BatchPayoutIncompleteError) {
    // Some transactions may have minted. Every key is already in slip-keys.jsonl and also on err.prepared
    // (not printed by console.log). err.txHashes and err.mintedSlips say what is known to be on Base.
    console.error(err.message, err.txHashes);
  }
  throw err;
}
```

---

### 2. Prediction-Market `Keep in Slips` Shielded Payout

Let winning traders move payouts into a `1:1` non-commingled, fresh ephemeral key (`0%` 1st `Keep` fee) so public copy-trading graphs cannot link their trading history to their personal spending wallet.

A keep moves the slip to a new key, and a split moves the change to a new key. Once the signed permit has left your process it can still land on Base after any error, and only that new key can then claim or take back the slip. So the recipe derives the new keys from a master key you already keep (`recoveryMasterKey`, so the recovery scan can find them again) **and** stores each key before anything is sent (`onBeforeBroadcast`). If the send fails, the error is an `OperationOutcomeUnknownError` that carries the new key as well (`err.newPrivateKey`, not printed by `console.log`); `err.definitePreBroadcast` is `true` only when nothing can have been sent.

```ts
import { createPublicClient, http } from 'viem';
import { base } from 'viem/chains';
import { parseSlipUrl } from '@cryptoslip/sdk/link';
import { keepSlip, OperationOutcomeUnknownError, splitAndPay } from '@cryptoslip/sdk/operations';
import { RelayGatewayClient } from '@cryptoslip/sdk/paymaster';

const publicClient = createPublicClient({ chain: base, transport: http('https://mainnet.base.org') });
const relayClient = new RelayGatewayClient();
// A key you already store safely (not the slip key). Every new slip key is derived from it.
const recoveryMasterKey = process.env.SLIP_RECOVERY_MASTER_KEY as `0x${string}`;
// saveSlipKeys: the write-ahead store of recipe 1.

// 1. Parse the inbound payout link ('<YOUR_SLIP_URL>') strictly from its # fragment
const parsed = parseSlipUrl('<YOUR_SLIP_URL>');
if (!parsed?.claimKey) throw new Error('Expected open slip URL');

try {
  // 2. Rotate claimSigner on-chain at 0% fee into a fresh local key (invalidating the original link)
  const kept = await keepSlip({
    publicClient,
    relayClient,
    slipId: parsed.id,
    vault: parsed.vault,
    claimSigner: parsed.claimKey,
    recoveryMasterKey,
    onBeforeBroadcast: (rotated) => saveSlipKeys({ kind: 'keep', ...rotated }),
  });

  // 3. Spend an exact slice ($2.50 USDC) to a merchant while keeping remaining change in a new rotated slip
  const spend = await splitAndPay({
    publicClient,
    relayClient,
    slipId: kept.slipId,
    vault: kept.vault,
    claimSigner: kept.newClaimPrivateKey,
    paymentAmount: 2_500_000n,
    merchant: '0x1111111111111111111111111111111111111199',
    recoveryMasterKey,
    onBeforeBroadcast: (change) => saveSlipKeys({ kind: 'split', vault: kept.vault, ...change }),
  });

  console.log('Merchant paid in tx:', spend.txHash);
} catch (err) {
  if (err instanceof OperationOutcomeUnknownError) {
    // The new key is already stored (and on err.newPrivateKey). Wait for the permit deadline or check the
    // slip on Base before you retry: a retry signs a second permit for the same slip.
    console.error(err.message);
  }
  throw err;
}
```

#### 2b. Combine many slips into one

`combineSlips` sends one transaction per batch of up to 10 slips (and one per No take-back creator), each with its own change key. The hook runs once per batch, before that batch is signed or sent, and says where its key came from (`changeKeySource`: `'derived'`, or `'random_after_collision'` when the derived address was not allowed for that batch, or `'random'` without `recoveryMasterKey`). If batch N fails, the error carries the hashes and change keys of batches 1 to N-1 (`err.completedBatches`) and the key of batch N.

```ts
import { combineSlips, OperationOutcomeUnknownError } from '@cryptoslip/sdk/operations';

try {
  const combined = await combineSlips({
    publicClient,
    relayClient,
    slips: heldSlips.map((s) => ({ slipId: s.slipId, claimSigner: s.claimPrivateKey })),
    vault: 'v33',
    recoveryMasterKey,
    onBeforeBroadcast: (batch) => saveSlipKeys({ kind: 'combine', ...batch }),
  });
  console.log(combined.executedBatches.map((b) => b.txHash));
} catch (err) {
  if (err instanceof OperationOutcomeUnknownError) {
    console.error(err.message, err.completedBatches.map((b) => b.txHash));
  }
  throw err;
}
```

---

### 3. Hono / HTTP `402` `withCryptoSlip()` Zero-Key Tollbooth + Confirmed Overcharge Refunds

Gate any paid API, inference endpoint, or webhook behind confirmed Base settlement straight into a watch-only merchant Safe (**zero private key on the API server**).

- For one process where restarts do not matter, set `singleProcess: true` (the in-memory store protects one process only; a restart forgets redeemed payments and a second instance does not see it).
- For serverless, load-balanced, or multi-instance hosts, pass a durable shared `PaymentReplayStore` (`scope: 'shared'`). **Two distinct services sharing one `merchantAddress` MUST share one `PaymentReplayStore`** so one `X-Payment-Tx` payment cannot serve both services.
- Submitting a claim link in `X-Slip` is intended only over TLS terminated by infrastructure the merchant controls; prefer signed permits or signed `X-Payment-Tx` proofs (`signPaymentProof`) when third-party proxies sit in front.

```ts
import { Hono } from 'hono';
import { createPublicClient, http } from 'viem';
import { base } from 'viem/chains';
import { createInMemoryPaymentReplayStore, type PaymentReplayStore } from '@cryptoslip/sdk/replayStore';
import { withCryptoSlip, issueRefundSlip } from '@cryptoslip/sdk/middleware';

const app = new Hono();
const publicClient = createPublicClient({ chain: base, transport: http('https://mainnet.base.org') });
const MERCHANT_SAFE = '0x1111111111111111111111111111111111111199'; // Replace with your own watch-only Base Safe

// Single-process dev/hobby deployment (replace with your SQL/Redis PaymentReplayStore in production!)
const replayStore: PaymentReplayStore = createInMemoryPaymentReplayStore();

// Derive orderId AND price from the SAME request field (`order`) so a payer cannot decouple
// a cheap tier from a higher-priced order ID.
const orderPrices: Record<string, bigint> = {
  'ord-fast-42': 250_000n, // 0.25 USDC
  'ord-deep-99': 1_000_000n, // 1.00 USDC
};
const orderFromRequest = (req: Request): string | undefined =>
  new URL(req.url).searchParams.get('order') ?? undefined;

app.post(
  '/v1/completions',
  withCryptoSlip({
    publicClient,
    replayStore,
    singleProcess: true, // Omit when passing a durable `scope: 'shared'` replayStore
    merchantAddress: MERCHANT_SAFE,
    asset: 'USDC',
    minNetAmount: 250_000n,
    resolveMinNetAmount: (req) => {
      const orderId = orderFromRequest(req);
      return (orderId && orderPrices[orderId]) || 250_000n;
    },
    resolveOrderId: orderFromRequest,
    requireNoTakeBack: true,
    merchantLabel: 'Inference API',
  }),
  async (c) => {
    const settlement = c.get('cryptoSlip');

    // Optional: issue at most one on-chain-verified refund slip and place `refund.slipUrl` in the JSON body
    const refundOutcome = await issueRefundSlip({
      settlement,
      usedNetAmount: 100_000n,
      publicClient,
      replayStore,
      source: {
        kind: 'mint',
        mintRefundSlip: async ({ refundDelta, asset, vault, cancelLockedUntil }) =>
          mintMerchantRefundSlip({ refundDelta, asset, vault, cancelLockedUntil }),
      },
      onRefundIssued: async (refund) => saveSlipKeys({ kind: 'refund', ...refund }),
    });

    return Response.json({
      ok: true,
      settledNet: settlement.receipt.netAmount,
      txHash: settlement.receipt.txHash,
      paymentKey: settlement.paymentKey,
      refundSlipUrl: refundOutcome.issued ? refundOutcome.refund.slipUrl : null,
      output: 'Verified completion result',
    });
  },
);
```

---

### 4. `$1.00+` Burn-on-Play VOPRF Encrypted Voice Slip

Attach an end-to-end `AES-256-GCM` (`32 KB` block-padded) + RFC 9497 `P-256` VOPRF burn-on-play voice message to any slip worth `>= $1.00` USD equivalent. The decryption key (`&vk=`) travels exclusively inside the `#` URL fragment and is zeroized from memory after use.

```ts
import { encryptVoiceEnvelope, uploadBurnOnPlayVoice } from '@cryptoslip/sdk/voice';
import { encodeSlipUrl } from '@cryptoslip/sdk/link';

// 1. Encrypt audio bytes locally with 32 KB length-hiding padding (enforces >= $1.00 slip floor)
const envelope = await encryptVoiceEnvelope(audioBytes, 'audio/webm;codecs=opus', {
  asset: 'USDC',
  slipAmount: 5_000_000n, // $5.00 USDC slip
});

// 2. Upload burn-on-play voice note via RFC 9497 VOPRF pass to isolated voice vault
const uploaded = await uploadBurnOnPlayVoice({
  audioBytes,
  asset: 'USDC',
  slipAmount: 5_000_000n,
  slipId: '1024',
  vault: 'v33',
  claimPrivateKey: ephemeralClaimKey,
  beneficiarySigner: partnerSigner,
});

// 3. Embed _vn1 + #...&vk=<voiceKey> strictly inside the URL # fragment
const { webUrl } = encodeSlipUrl({
  id: '1024',
  amount: 5,
  asset: 'USDC',
  vault: 'v33',
  mode: 'open',
  claimKey: ephemeralClaimKey,
  hasVoiceNote: true,
  voiceKey: uploaded.fragmentVoiceKey ?? envelope.voiceKeyBase64Url,
});
```

---

### 5. Verified Payment Receipts, Once-Only Redemption & Printable HTML

Produce portable, tamper-evident `PaymentReceiptBundleV1` proofs (`JSON`, `CSV`, or self-contained printable HTML) with `issueVerifiedPaymentReceipt`. Use `verifyPaymentReceiptOnChain` for stateless chain facts, and `redeemPaymentReceipt` with a `PaymentReplayStore` to enforce once-only delivery.

```ts
import { createPublicClient, http } from 'viem';
import { base } from 'viem/chains';
import { createInMemoryPaymentReplayStore } from '@cryptoslip/sdk/replayStore';
import {
  issueVerifiedPaymentReceipt,
  verifyPaymentReceiptOnChain,
  redeemPaymentReceipt,
  renderPrintableReceiptHtml,
} from '@cryptoslip/sdk/receipts';

const publicClient = createPublicClient({ chain: base, transport: http('https://mainnet.base.org') });
const replayStore = createInMemoryPaymentReplayStore();
const MERCHANT = '0x1111111111111111111111111111111111111199';

const { bundle } = await issueVerifiedPaymentReceipt(publicClient, {
  vault: 'v33',
  slipId: '1024',
  txHash: ('0x' + 'ab'.repeat(32)) as `0x${string}`,
  settlementType: 'split_pay',
  asset: 'USDC',
  recipient: MERCHANT,
  merchantLabel: 'Acme Cloud',
  orderId: 'ord_9912',
});

// Stateless chain verification (requires expectedRecipient and expectedAsset whenever minNetAmount is set)
const verification = await verifyPaymentReceiptOnChain(publicClient, bundle, {
  expectedRecipient: MERCHANT,
  expectedAsset: 'USDC',
  minNetAmount: 5_000_000n,
});

// Deliver once using a shared PaymentReplayStore
const redeemed = await redeemPaymentReceipt(publicClient, bundle, {
  expectedRecipient: MERCHANT,
  expectedAsset: 'USDC',
  minNetAmount: 5_000_000n,
  replayStore,
});
if (redeemed.status === 'redeemed') {
  const printableHtml = renderPrintableReceiptHtml(bundle, verification);
  console.log('Verified Base settlement receipt HTML length:', printableHtml.length);
}
```

---

## Upgrading to 2.0

Every breaking change in the 2.0 paywall and receipt release:

- **M1:** `verifyPaymentReceiptOnChain` requires `expectedRecipient` (`EXPECTED_RECIPIENT_REQUIRED`).
- **M2:** Setting `minNetAmount` requires `expectedAsset` (`MIN_AMOUNT_NEEDS_ASSET`).
- **M3:** `keep` and `mint` bundles are refused as payments (`NOT_A_PAYMENT`); explicit `allowedSettlementTypes` opt-in returns `isPayment: false` with no amounts or `paymentKey`.
- **M4:** `requireIssuerSignature` and `expectedOrderId` require a pinned `expectedIssuer`; `issuerVerified` is returned only when `expectedIssuer` is pinned.
- **M5:** Verification clients must implement `getChainId`, `getBlock`, `readContract` (plus `getTransaction` for ETH direct transfers and `getBlockNumber` when `minConfirmations > 0`).
- **M6:** Receipts whose gross/fee contradict Base logs, combine receipts naming a non-first consumed slip, or direct receipts counting vault/router payouts are refused.
- **M7:** Verification refusals carry a stable machine-readable `code` field; branch on `code` instead of `reason`.
- **M8:** `withCryptoSlip` / `createCryptoSlipTollbooth` returns `503 replay_store_required` until given a `scope: 'shared'` `replayStore` or `singleProcess: true`.
- **M9:** `SlipReplayGuard`, `ReplayAcquireOutcome`, and `config.replayGuard` are replaced by `PaymentReplayStore` (`@cryptoslip/sdk/replayStore`); `maxSettledCacheEntries` is ignored.
- **M10:** `verifySettledTxOnChain` is removed (`false` throws `TollboothConfigError`); Paths A and B always confirm settlement on Base before serving.
- **M11:** Path C (`X-Payment-Tx`) requires `X-Payment-Payer` + `X-Payment-Payer-Signature` (use `signPaymentProof`) and rejects proofs older than `maxProofAgeSec` (default 1 hour) or older than `replayStore.retainedSinceSec`.
- **M12:** `X-Order-Id` never names an order; set `resolveOrderId` (conflicting headers return `400`, values restricted to 1–64 printable ASCII chars excluding `" < > \`).
- **M13:** Malformed request input returns `400` with fixed messages and `code`; pricing hook errors return `500` and raw errors go only to `onError`.
- **M14:** The Express/Node adapter no longer parses `Host` or `X-Forwarded-Proto` into `request.url` and returns `405` on unsupported methods; read the `host` header directly if needed.
- **M15:** Paid answers carry `Cache-Control: private, no-store` and an expanded `Vary` header so shared caches never serve paid content.
- **M16:** `attachRefundSlipHeader` requires 2.0 `IssueRefundSlipOptions` (`settlement`, `usedNetAmount`, `publicClient`, `replayStore`, `source`, `onRefundIssued`) and omits claim links from headers by default; prefer `issueRefundSlip` and place `refund.slipUrl` in the response body.
- **M17:** `renderPrintableReceiptHtml(bundle)` displays `"Not checked on chain"` and `"Stated amount"` unless passed a matching `verification` result.
- **M18:** `formatReceiptsCsv` throws `ReceiptExportError('DUPLICATE_TRANSACTION')` on duplicate `(txHash, recipient)` rows unless `{ allowSameTransaction: true }` is passed.

---

## Out-of-Context Agent Firewall (`@cryptoslip/sdk/policy`)

Wrap any `SlipSigner` with `createPolicyGuardedSigner` to enforce deterministic per-call caps, sliding-window rate limits, protocol contract denylists, canonical `NARALiquidityHookV5` swap verification, and output secret scrubbing (`redactSecretsFromToolOutput`) before signing. For a turnkey Model Context Protocol stdio server, see [`@cryptoslip/mcp`](../mcp/README.md).

### Scrubbing secrets from tool output

`redactSecretsFromToolOutput` (and `BoundedAgentPolicy.redactOutput`) removes every claim-secret text form listed in `CLAIM_SECRET_TEXT_FORMS` (`link.ts`): long `_k`, `_s` and `_z` payload parts, compact `k=`, `s=`, `z=` links, `seal=` / `l=`, `code=`, `vk=`, `en=` (also with percent-encoded names), the 69-byte binary payload as hex or base64, and any bare 64-hex value. The same list drives the link checks (`containsClaimKey`, `requiresFragmentOnlyTransport`) and the relay client's refusal to send a body that holds a secret. A string that still holds a secret after URL decoding is replaced whole.

A bare 64-hex value looks exactly like a private key, so transaction hashes inside text (a CSV row, a printable receipt, a log line) are removed too. Name the public values your own code produced to keep exactly those:

```typescript
const out = redactSecretsFromToolOutput(
  { csvRow: formatReceiptCsvRow(bundle), html: renderPrintableReceiptHtml(bundle) },
  { publicHexValues: [bundle.txHash] }, // case and 0x do not matter
);
```

Every other 64-hex value is still removed, and a named value under a secret field name (`privateKey`, `claimKey`, ...) or in a key position (`_k<hex>`) is still removed. Never fill `publicHexValues` from text that a model, a payer or a merchant chose.
