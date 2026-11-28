import { hmac } from '@noble/hashes/hmac';
import { sha256 } from '@noble/hashes/sha256';
import {
  formatUnits,
  getAddress,
  isAddress,
  isHex,
  recoverMessageAddress,
  recoverTypedDataAddress,
  type Address,
  type Hex,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { CRYPTO_SLIP_VAULT_V32_ABI } from './abi.js';
import {
  BASE_CHAIN_ID,
  BLOCKED_PAYMENT_TARGETS,
  CANONICAL_SHARE_ORIGIN,
  DEFAULT_CRYPTOSLIP_BUILDER_CODE,
  ISSUE_VAULT,
  MAX_COMBINE_SLIPS,
  NO_TAKE_BACK_LOCK,
  SlipStatus,
  VAULTS,
  WORKER_RELAY_GATEWAY,
  ZERO_ADDRESS,
  assetAddress,
  decimalsForAsset,
  deductProtocolFeeCeiling,
  grossUpForExactNet,
  minSlipAmount,
  normalizeSdkAsset,
  vaultTagForAddress,
  type AnyAssetSymbol,
  type SdkAssetSymbol,
} from './constants.js';
import {
  assertFragmentSafeUrl,
  buildPopupCheckoutUrl,
  buildWatchOnlyPosUrl,
  encodeSlipUrl,
  parseSlipUrl,
} from './link.js';
import {
  buildCashPermitTypedData,
  buildRearrangePermitTypedData,
  buildSplitPermitTypedData,
  computePermitDeadline,
  signCashPermit,
} from './permits.js';
import {
  createSignedPaymentReceipt,
  findPaymentsInTransaction,
  type PayingSettlementType,
  type PaymentMatch,
  type PaymentReceiptBundleV1,
  type PaymentReceiptTxReceiptLike,
  type ReceiptIssuerSigner,
  type ReceiptVerificationPublicClient,
} from './receipts.js';
import {
  issueReceiptFromVerifiedMatch,
  parseSlipRecordTuple,
  verifyPaymentMatchOnChain,
} from './internal/verifiedReceipt.js';
import {
  ReplayStoreFullError,
  acquireAll,
  getProcessReplayStore,
  releaseAllLeases,
  type AcquiredStoreLease,
  type PaymentReplayRecord,
  type PaymentReplayStore,
} from './replayStore.js';
import { voiceBase64UrlToBytes, voiceBytesToBase64Url } from './voice.js';

export const X_SLIP_HEADER = 'X-Slip' as const;
export const X_PAYMENT_TX_HEADER = 'X-Payment-Tx' as const;
export const X_PAYMENT_PAYER_HEADER = 'X-Payment-Payer' as const;
export const X_PAYMENT_PAYER_SIGNATURE_HEADER = 'X-Payment-Payer-Signature' as const;
export const X_PAYMENT_RESUME_HEADER = 'X-Payment-Resume' as const;
export const X_ORDER_ID_HEADER = 'X-Order-Id' as const;
export const X_CRYPTOSLIP_ACCEPT_HEADER = 'X-CryptoSlip-Accept' as const;
export const X_CRYPTOSLIP_ERROR_HEADER = 'X-CryptoSlip-Error' as const;
export const X_PAYMENT_RECEIPT_HEADER = 'X-Payment-Receipt' as const;
export const X_PAYMENT_REFUND_SLIP_HEADER = 'X-Payment-Refund-Slip' as const;
export const X_PAYMENT_REFUND_SLIP_ID_HEADER = 'X-Payment-Refund-Slip-Id' as const;
export const X_PAYMENT_REFUND_AMOUNT_HEADER = 'X-Payment-Refund-Amount' as const;
export const X_PAYMENT_REFUND_STATUS_HEADER = 'X-Payment-Refund-Status' as const;
export const X_CRYPTOSLIP_PARTNER_KEY_HEADER = 'X-CryptoSLIP-Partner-Key' as const;
export const X_CRYPTOSLIP_EVENT_HEADER = 'X-CryptoSLIP-Event' as const;
export const X_CRYPTOSLIP_DELIVERY_ID_HEADER = 'X-CryptoSLIP-Delivery-Id' as const;
export const X_CRYPTOSLIP_SIGNATURE_HEADER = 'X-CryptoSLIP-Signature' as const;

const INSPECT_CUSTOM = Symbol.for('nodejs.util.inspect.custom');

const PAID_VARY_HEADERS = [
  'Authorization',
  'X-Slip',
  'X-Payment-Slip',
  'X-Payment-Tx',
  'X-Tx-Hash',
  'X-Payment-Payer',
  'X-Payment-Payer-Signature',
  'X-Payment-Resume',
  'X-Order-Id',
] as const;

const ALLOWED_NODE_HTTP_METHODS = new Set([
  'GET',
  'HEAD',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
  'OPTIONS',
]);

// ============================================================================
// Structured Error Classes (`C1`, `C6`, `D1`, `D4`)
// ============================================================================

export class TollboothInputError extends Error {
  readonly code: string;
  readonly status: number;

  constructor(code: string, message?: string, status = 400) {
    super(message ?? fixedErrorMessage(code));
    this.name = 'TollboothInputError';
    this.code = code;
    this.status = status;
  }
}

export class TollboothConfigError extends Error {
  readonly code: string;

  constructor(code: string, message?: string) {
    super(message ?? `Invalid tollbooth configuration (${code})`);
    this.name = 'TollboothConfigError';
    this.code = code;
  }
}

export class RelaySettlementError extends Error {
  readonly definitePreBroadcast: boolean;
  readonly status?: number;

  constructor(message: string, opts: { definitePreBroadcast: boolean; status?: number }) {
    super(message);
    this.name = 'RelaySettlementError';
    this.definitePreBroadcast = opts.definitePreBroadcast;
    this.status = opts.status;
  }
}

export interface RefundMintRecoveryDescriptor {
  slipId: string;
  claimKey: Hex;
  vault: 'v33' | 'v32';
  refund?: IssuedRefundSlip;
}

export class RefundMintRecoveryError extends Error {
  readonly code = 'REFUND_MINT_RECOVERY_REQUIRED' as const;
  readonly paymentKey: string;
  readonly causeCode: string;
  declare readonly mintedDescriptor: RefundMintRecoveryDescriptor;

  constructor(
    message: string,
    params: {
      paymentKey: string;
      causeCode: string;
      mintedDescriptor: RefundMintRecoveryDescriptor;
    },
  ) {
    super(message);
    this.name = 'RefundMintRecoveryError';
    this.paymentKey = params.paymentKey;
    this.causeCode = params.causeCode;
    Object.defineProperty(this, 'mintedDescriptor', {
      value: params.mintedDescriptor,
      enumerable: false,
      configurable: true,
      writable: false,
    });
    Object.defineProperty(this, INSPECT_CUSTOM, {
      value: () =>
        `RefundMintRecoveryError(${this.causeCode}, paymentKey=${this.paymentKey}, slipId=${params.mintedDescriptor.slipId}, vault=${params.mintedDescriptor.vault})`,
      enumerable: false,
      configurable: true,
    });
  }
}

const FIXED_ERROR_MESSAGES: Readonly<Record<string, string>> = {
  payment_required: 'Payment required. Submit X-Slip or a signed X-Payment-Tx proof.',
  replay_store_required: 'Server requires a shared replay store or singleProcess configuration.',
  replay_store_unavailable: 'Payment replay store is temporarily unavailable.',
  client_incomplete: 'Server RPC client is missing a required Base chain method.',
  invalid_price: 'Server pricing resolver returned an invalid required amount.',
  pricing_failed: 'Server pricing resolver failed to price this request.',
  order_id_invalid: 'Server order resolver returned an invalid order reference.',
  invalid_order_id: 'X-Order-Id header contains invalid characters or length.',
  order_id_mismatch: 'X-Order-Id header does not match the merchant order for this request.',
  invalid_request: 'Malformed HTTP request path, method, or headers.',
  method_not_allowed: 'HTTP method is not allowed for this endpoint.',
  invalid_permit: 'Malformed or invalid signed permit payload.',
  invalid_slip: 'Invalid or unsafe slip link header.',
  invalid_tx_proof: 'Submitted transaction proof is invalid or did not pay the merchant.',
  payer_proof_required: 'Transaction hash proof requires X-Payment-Payer and X-Payment-Payer-Signature.',
  invalid_payer_proof: 'Payer signature proof is malformed or did not verify.',
  payer_mismatch: 'Signed payer does not match the on-chain payment sender or slip signer.',
  wrong_chain: 'Server RPC client is not connected to Base (chain ID 8453).',
  block_unavailable: 'Unable to fetch the confirmed block header from Base.',
  proof_too_old: 'Payment transaction is older than the allowed proof window.',
  not_confirmed: 'Payment transaction has not reached the required confirmation depth.',
  insufficient_net_amount: 'Confirmed net payment is below the required minimum.',
  insufficient_slip_amount: 'Submitted slip amount is below the required gross amount.',
  tx_in_flight: 'Payment proof is already being processed in a concurrent request.',
  slip_in_flight: 'Slip is already being settled in a concurrent request.',
  already_used: 'Payment has already been used.',
  invalid_claim_key: 'Slip claim key does not match the on-chain claim signer.',
  invalid_permit_signature: 'Signed permit signature or deadline failed verification.',
  slip_not_active: 'Submitted slip is not active on Base.',
  asset_mismatch: 'Submitted slip asset does not match the required asset.',
  no_take_back_required: 'Instant settlement requires an active No take-back slip at nonce 0.',
  mixed_locked_creators: 'No take-back slips from different creators cannot be combined together.',
  recipient_mismatch: 'Signed permit recipient does not match the merchant address.',
  dust_cliff: 'Split or combine change remainder is below the minimum slip amount.',
  invalid_change_signer: 'Split or combine change destination and signer parameters are invalid.',
  settlement_failed: 'Slip settlement did not succeed on Base.',
  settlement_pending: 'Slip settlement is pending confirmation on Base; retry with resume token.',
  settlement_unknown: 'Slip settlement outcome is unconfirmed; check status before retrying.',
  internal_error: 'Internal error while verifying payment.',
};

function fixedErrorMessage(code: string): string {
  return FIXED_ERROR_MESSAGES[code] ?? 'Payment request could not be completed.';
}

// ============================================================================
// Tollbooth Types & Helpers (`C1`, `C5`, `C8`, `C9`)
// ============================================================================

export type TollboothPublicClient = ReceiptVerificationPublicClient & {
  readContract(args: {
    address: Address;
    abi: readonly unknown[];
    functionName: string;
    args?: readonly unknown[];
  }): Promise<unknown>;
  getBlock?(args?: { blockNumber?: bigint }): Promise<{ timestamp: bigint | number; number?: bigint | number }>;
  /** Optional ERC-1271 / smart-contract signature verifier for contract-wallet Path C payers. */
  verifyMessage?(args: { address: Address; message: string; signature: Hex }): Promise<boolean>;
  /** Optional ERC-1271 / smart-contract typed-data verifier for Path B pre-relay spam filtering. */
  verifyTypedData?(args: {
    address: Address;
    domain: Record<string, unknown>;
    types: Record<string, readonly { name: string; type: string }[]>;
    primaryType: string;
    message: Record<string, unknown>;
    signature: Hex;
  }): Promise<boolean>;
};

export type InboundSignedPermitPayload =
  | {
      kind?: 'cash';
      vault?: 'v33' | 'v32' | Address;
      slipId: string | number;
      recipient?: Address;
      relayer?: Address;
      deadline: string | number;
      signature: Hex;
      referralConsentSignature?: Hex;
    }
  | {
      kind: 'split';
      vault?: 'v33' | 'v32' | Address;
      slipId: string | number;
      paymentAmount: string;
      merchant: Address;
      changeReceiver: Address;
      newChangeSigner: Address;
      relayer?: Address;
      deadline: string | number;
      signature: Hex;
    }
  | {
      kind: 'combine';
      vault?: 'v33' | 'v32' | Address;
      slipIds: Array<string | number>;
      signatures: Hex[];
      paymentAmount: string;
      merchant: Address;
      changeReceiver: Address;
      newChangeSigner: Address;
      relayer?: Address;
      deadline: string | number;
    };

export interface TollboothSettleRequest {
  mode: 'cash' | 'split' | 'combine';
  vault: 'v33' | 'v32';
  vaultAddress: Address;
  merchantAddress: Address;
  asset: SdkAssetSymbol;
  grossAmount: bigint;
  expectedNetAmount: bigint;
  relayBody: Record<string, unknown>;
}

export interface TollboothSettleResult {
  txHash: Hex;
  blockNumber?: number;
  blockTimestamp?: number;
  grossAmount?: bigint;
  feeAmount?: bigint;
  netAmount?: bigint;
}

export interface CryptoSlipTollboothConfig {
  /** Watch-only destination wallet or cold Safe receiving funds (zero private key on server!). */
  merchantAddress: Address | string;
  /** Accepted asset (`'USDC' | 'cbBTC' | 'ETH' | 'NARA'`, defaults to `'USDC'`). */
  asset?: AnyAssetSymbol;
  /** Minimum net atomic amount merchant must receive (used when `resolveMinNetAmount` is omitted). */
  minNetAmount: bigint;
  /** Optional dynamic per-request pricing hook. */
  resolveMinNetAmount?: (request: Request) => bigint | Promise<bigint>;
  /** Vault tag (`'v33'` default or `'v32'`). */
  vault?: 'v33' | 'v32';
  /** Fee handling mode: `'payer_gross_up'` (`default`) or `'merchant_absorbs'`. */
  feeMode?: 'payer_gross_up' | 'merchant_absorbs';
  /**
   * When `true` (`default`), requires inbound slips on Path A and Path B cash to carry
   * `No take-back` (`cancelLockedUntil === 9_999_999_999n` and `nonces(slipId) === 0n`).
   */
  requireNoTakeBack?: boolean;
  merchantLabel?: string;
  /**
   * Authoritative merchant order resolver. `X-Order-Id` NEVER names an order; when this hook is
   * set, any `X-Order-Id` header must equal its normalized return value (or the request is refused 400).
   */
  resolveOrderId?: (request: Request) => string | undefined | Promise<string | undefined>;
  appOrigin?: string;
  /** Base `8453` RPC public client used for chain verification and settlement confirmation. */
  publicClient: TollboothPublicClient;
  /** Custom settlement executor (defaults to Watch-Only Relay HTTP `/api/relay/{cash,split,rearrange}`). */
  settler?: (req: TollboothSettleRequest) => Promise<TollboothSettleResult>;
  relayUrls?: readonly string[];
  partnerApiKey?: string;
  fetchFn?: typeof fetch;
  /** Optional receipt signer (omit on zero-key watch-only servers). */
  receiptSigner?: ReceiptIssuerSigner;
  /** HTTP status returned when a concurrent/replayed payment is rejected (`default: 409`). */
  replayStatusCode?: 409 | 402;
  /** Shared or single-process replay store (`default: getProcessReplayStore()`). */
  replayStore?: PaymentReplayStore;
  /**
   * Must be explicitly set to `true` when relying on the default in-memory process store.
   * Without a shared `replayStore` or `singleProcess: true`, payment proofs fail closed with `503`.
   */
  singleProcess?: boolean;
  /** Maximum age in seconds for Path C `X-Payment-Tx` proofs (`60..604_800`, default `3600`). */
  maxProofAgeSec?: number;
  /** Maximum wait in milliseconds for Path A/B settlement confirmation (`5_000..600_000`, default `60_000`). */
  settlementTimeoutMs?: number;
  /** Poll interval in milliseconds while awaiting confirmation (`200..10_000`, default `1_000`). */
  settlementPollMs?: number;
  /** Minimum extra block confirmations beyond inclusion (`0..64`, default `0`). */
  minConfirmations?: number;
  /** Optional deterministic clock returning Unix seconds (for tests). */
  nowSec?: () => number;
  /** Optional error sink receiving raw internal/RPC/hook errors (never echoed in HTTP bodies). */
  onError?: (err: unknown, info: { code: string }) => void;
  /** @deprecated Ignored in 2.0; configure `replayStore` instead. */
  maxSettledCacheEntries?: number;
}

export interface CryptoSlipChallengeDescriptor {
  version: 1;
  scheme: 'cryptoslip-v32';
  chainId: 8453;
  vault: 'v33' | 'v32';
  vaultAddress: Address;
  recipient: Address;
  asset: SdkAssetSymbol;
  minNetAmount: string;
  grossAmountRequired: string;
  requireNoTakeBack: boolean;
  checkoutUrl: string;
  posUrl: string;
  builderCode: 'bc_ea68lz8s';
  merchantLabel?: string;
  orderId?: string;
}

export interface CryptoSlipSettlementContext {
  receipt: PaymentReceiptBundleV1;
  paymentKey: string;
  confirmed: true;
  payer?: Address;
  slipId: string;
  txHash: Hex;
  asset: SdkAssetSymbol;
  vault: 'v33' | 'v32';
  grossAmount: bigint;
  feeAmount: bigint;
  netAmount: bigint;
  minNetAmountRequired: bigint;
  overpaidNetAmount: bigint;
  orderId?: string;
}

export type TollboothVerificationResult =
  | { ok: true; context: CryptoSlipSettlementContext }
  | { ok: false; response: Response };

// ============================================================================
// Pure Formatting, Normalization & Crypto Helpers
// ============================================================================

function bytesToLowerHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += (bytes[i] ?? 0).toString(16).padStart(2, '0');
  }
  return out;
}

function randomHex32(): string {
  const bytes = new Uint8Array(32);
  globalThis.crypto.getRandomValues(bytes);
  return bytesToLowerHex(bytes);
}

function hashResumeToken(token: string): Hex {
  const digest = sha256(new TextEncoder().encode(token));
  return `0x${bytesToLowerHex(digest)}` as Hex;
}

function constantTimeHexEqual(a: string, b: string): boolean {
  const la = a.toLowerCase();
  const lb = b.toLowerCase();
  if (la.length !== lb.length) return false;
  let diff = 0;
  for (let i = 0; i < la.length; i++) {
    diff |= la.charCodeAt(i) ^ lb.charCodeAt(i);
  }
  return diff === 0;
}

function resumeTokenMatches(rawHeader: string | undefined, expectedHash: Hex | undefined): boolean {
  if (!rawHeader || !expectedHash) return false;
  const trimmed = rawHeader.trim();
  if (!trimmed || trimmed.length > 256) return false;
  return constantTimeHexEqual(hashResumeToken(trimmed), expectedHash);
}

/**
 * Normalizes a merchant or inbound `orderId` (`C5.1`):
 * trimmed, length 1..64, every character in `0x21..0x7E` excluding `"`, `<`, `>`, `\`.
 */
export function normalizeOrderId(raw: string): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim();
  if (trimmed.length < 1 || trimmed.length > 64) return undefined;
  for (let i = 0; i < trimmed.length; i++) {
    const c = trimmed.charCodeAt(i);
    if (c < 0x21 || c > 0x7e || c === 0x22 || c === 0x3c || c === 0x3e || c === 0x5c) {
      return undefined;
    }
  }
  return trimmed;
}

function escapeJsonNonAscii(json: string): string {
  let out = '';
  for (let i = 0; i < json.length; i++) {
    const c = json.charCodeAt(i);
    if (c > 0x7e) {
      out += `\\u${c.toString(16).padStart(4, '0')}`;
    } else {
      out += json[i]!;
    }
  }
  return out;
}

function sanitizeWwwAuthRealm(raw: string): string {
  let out = '';
  for (let i = 0; i < raw.length; i++) {
    const c = raw.charCodeAt(i);
    if (c < 0x20 || c > 0x7e || c === 0x22 || c === 0x5c) {
      out += '?';
    } else {
      out += raw[i]!;
    }
  }
  return out || 'CryptoSLIP';
}

function validateMerchantLabel(label: string): void {
  if (typeof label !== 'string' || label.length > 64) {
    throw new TollboothConfigError('LABEL_INVALID', 'merchantLabel must be at most 64 characters');
  }
  for (let i = 0; i < label.length; i++) {
    const c = label.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) {
      throw new TollboothConfigError('LABEL_INVALID', 'merchantLabel must not contain control characters');
    }
  }
}

function validateAppOrigin(rawOrigin: string): string {
  if (typeof rawOrigin !== 'string' || rawOrigin.length === 0 || rawOrigin.length > 256) {
    throw new TollboothConfigError('ORIGIN_INVALID', 'appOrigin must be a valid ASCII HTTPS origin');
  }
  for (let i = 0; i < rawOrigin.length; i++) {
    const c = rawOrigin.charCodeAt(i);
    if (c <= 0x20 || c > 0x7e || c === 0x22 || c === 0x27 || c === 0x5c) {
      throw new TollboothConfigError('ORIGIN_INVALID', 'appOrigin contains disallowed characters');
    }
  }
  let parsed: URL;
  try {
    parsed = new URL(rawOrigin);
  } catch {
    throw new TollboothConfigError('ORIGIN_INVALID', 'appOrigin is not a valid URL');
  }
  const isLocalHttp =
    parsed.protocol === 'http:' &&
    (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1');
  if (parsed.protocol !== 'https:' && !isLocalHttp) {
    throw new TollboothConfigError('ORIGIN_INVALID', 'appOrigin must use https:// (or localhost http://)');
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new TollboothConfigError('ORIGIN_INVALID', 'appOrigin must not include credentials, query, or hash');
  }
  return rawOrigin.replace(/\/+$/, '');
}

function computeFeeThresholds(
  minNetAmount: bigint,
  feeMode: 'payer_gross_up' | 'merchant_absorbs',
): { grossRequired: bigint; requiredVaultNet: bigint; requiredDirectNet: bigint } {
  if (feeMode === 'merchant_absorbs') {
    return {
      grossRequired: minNetAmount,
      requiredVaultNet: deductProtocolFeeCeiling(minNetAmount),
      requiredDirectNet: minNetAmount,
    };
  }
  return {
    grossRequired: grossUpForExactNet(minNetAmount),
    requiredVaultNet: minNetAmount,
    requiredDirectNet: minNetAmount,
  };
}

function requiredNetForSettlementType(
  settlementType: PayingSettlementType,
  thresholds: { requiredVaultNet: bigint; requiredDirectNet: bigint },
): bigint {
  return settlementType === 'direct_transfer' || settlementType === 'swap_pay'
    ? thresholds.requiredDirectNet
    : thresholds.requiredVaultNet;
}

function mergeVaryHeader(existing: string | number | readonly string[] | null | undefined): string {
  const normalized = Array.isArray(existing)
    ? existing.join(', ')
    : existing == null
      ? null
      : String(existing);
  if (normalized && normalized.trim() === '*') return '*';
  const list: string[] = [];
  const seen = new Set<string>();
  const addToken = (tok: string) => {
    const t = tok.trim();
    if (!t) return;
    const lower = t.toLowerCase();
    if (seen.has(lower)) return;
    seen.add(lower);
    list.push(t);
  };
  if (normalized) {
    for (const part of normalized.split(',')) {
      if (part.trim() === '*') return '*';
      addToken(part);
    }
  }
  for (const h of PAID_VARY_HEADERS) {
    addToken(h);
  }
  return list.join(', ');
}

function applyPaidPrivacyHeaders(headers: Headers): void {
  headers.set('Cache-Control', 'private, no-store');
  headers.set('Vary', mergeVaryHeader(headers.get('Vary')));
}

// ============================================================================
// Payer Proof Helpers (`C9`)
// ============================================================================

/**
 * Builds the canonical EIP-191 message signed by a Path C (`X-Payment-Tx`) payer to prove
 * ownership of the submitted transaction and bind it to the merchant and order.
 */
export function buildPaymentProofMessage(p: {
  merchant: Address;
  txHash: Hex;
  orderId?: string;
}): string {
  const merchant = getAddress(p.merchant);
  const txHash = String(p.txHash).trim().toLowerCase();
  const order = p.orderId ?? '';
  return [
    'CryptoSLIP payment proof',
    'Version: 1',
    `Chain: ${BASE_CHAIN_ID}`,
    `Merchant: ${merchant}`,
    `Transaction: ${txHash}`,
    `Order: ${order}`,
  ].join('\n');
}

/**
 * Signs a Path C payment proof and returns the three headers (`X-Payment-Tx`, `X-Payment-Payer`,
 * `X-Payment-Payer-Signature`) required by `withCryptoSlip`.
 */
export async function signPaymentProof(
  signer: { address: Address; signMessage(args: { message: string }): Promise<Hex> },
  p: { merchant: Address; txHash: Hex; orderId?: string },
): Promise<Record<'X-Payment-Tx' | 'X-Payment-Payer' | 'X-Payment-Payer-Signature', string>> {
  const payer = getAddress(signer.address);
  const txHash = String(p.txHash).trim().toLowerCase() as Hex;
  if (!/^0x[0-9a-fA-F]{64}$/.test(txHash)) {
    throw new Error('signPaymentProof requires a 32-byte 0x-prefixed txHash');
  }
  const message = buildPaymentProofMessage({
    merchant: getAddress(p.merchant),
    txHash,
    orderId: p.orderId,
  });
  const signature = await signer.signMessage({ message });
  return {
    [X_PAYMENT_TX_HEADER]: txHash,
    [X_PAYMENT_PAYER_HEADER]: payer,
    [X_PAYMENT_PAYER_SIGNATURE_HEADER]: signature,
  };
}

// ============================================================================
// Inbound Header Parsing & Permit Shape Validation (`C6.1`)
// ============================================================================

const MAX_UINT256 = (1n << 256n) - 1n;

function parsePositiveDecimalOrInt(raw: unknown): string | null {
  if (typeof raw === 'number') {
    if (!Number.isSafeInteger(raw) || raw <= 0) return null;
    return String(raw);
  }
  if (typeof raw === 'string') {
    const t = raw.trim();
    if (!/^[1-9]\d{0,77}$/.test(t)) return null;
    if (BigInt(t) > MAX_UINT256) return null;
    return t;
  }
  return null;
}

function parseVaultField(raw: unknown): 'v33' | 'v32' | Address | undefined {
  if (raw === undefined || raw === null || raw === '') return undefined;
  if (raw === 'v33' || raw === 'v32') return raw;
  if (typeof raw === 'string' && isAddress(raw)) {
    const tag = vaultTagForAddress(raw);
    if (tag === 'v33' || tag === 'v32') return getAddress(raw);
  }
  throw new TollboothInputError('invalid_permit');
}

function parseAddressField(raw: unknown): Address {
  if (typeof raw !== 'string' || !isAddress(raw)) {
    throw new TollboothInputError('invalid_permit');
  }
  return getAddress(raw);
}

function parseOptionalAddressField(raw: unknown): Address | undefined {
  if (raw === undefined || raw === null || raw === '') return undefined;
  return parseAddressField(raw);
}

function parseSignatureHex(raw: unknown): Hex {
  if (typeof raw !== 'string' || !isHex(raw) || raw.length < 132 || raw.length % 2 !== 0) {
    throw new TollboothInputError('invalid_permit');
  }
  return raw;
}

function parseInboundPermit(obj: unknown): InboundSignedPermitPayload {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
    throw new TollboothInputError('invalid_permit');
  }
  const rec = obj as Record<string, unknown>;
  const kind = rec.kind === undefined ? 'cash' : rec.kind;
  if (kind !== 'cash' && kind !== 'split' && kind !== 'combine') {
    throw new TollboothInputError('invalid_permit');
  }

  const vault = parseVaultField(rec.vault);
  const relayer = parseOptionalAddressField(rec.relayer);
  const deadline = parsePositiveDecimalOrInt(rec.deadline);
  if (!deadline) {
    throw new TollboothInputError('invalid_permit');
  }

  if (kind === 'cash') {
    const slipId = parsePositiveDecimalOrInt(rec.slipId);
    if (!slipId) throw new TollboothInputError('invalid_permit');
    const recipient = parseOptionalAddressField(rec.recipient);
    const signature = parseSignatureHex(rec.signature);
    let referralConsentSignature: Hex | undefined;
    if (rec.referralConsentSignature !== undefined && rec.referralConsentSignature !== '') {
      referralConsentSignature = parseSignatureHex(rec.referralConsentSignature);
    }
    return {
      kind: 'cash',
      ...(vault !== undefined ? { vault } : {}),
      slipId,
      ...(recipient !== undefined ? { recipient } : {}),
      ...(relayer !== undefined ? { relayer } : {}),
      deadline,
      signature,
      ...(referralConsentSignature !== undefined ? { referralConsentSignature } : {}),
    };
  }

  if (kind === 'split') {
    const slipId = parsePositiveDecimalOrInt(rec.slipId);
    const paymentAmount = parsePositiveDecimalOrInt(rec.paymentAmount);
    if (!slipId || !paymentAmount) throw new TollboothInputError('invalid_permit');
    const merchant = parseAddressField(rec.merchant);
    const changeReceiver = parseAddressField(rec.changeReceiver);
    const newChangeSigner = parseAddressField(rec.newChangeSigner);
    const signature = parseSignatureHex(rec.signature);
    return {
      kind: 'split',
      ...(vault !== undefined ? { vault } : {}),
      slipId,
      paymentAmount,
      merchant,
      changeReceiver,
      newChangeSigner,
      ...(relayer !== undefined ? { relayer } : {}),
      deadline,
      signature,
    };
  }

  // kind === 'combine'
  if (!Array.isArray(rec.slipIds) || !Array.isArray(rec.signatures)) {
    throw new TollboothInputError('invalid_permit');
  }
  if (
    rec.slipIds.length === 0 ||
    rec.slipIds.length > MAX_COMBINE_SLIPS ||
    rec.signatures.length !== rec.slipIds.length
  ) {
    throw new TollboothInputError('invalid_permit');
  }
  const slipIds: string[] = [];
  const seenIds = new Set<string>();
  for (const item of rec.slipIds) {
    const parsedId = parsePositiveDecimalOrInt(item);
    if (!parsedId || seenIds.has(parsedId)) {
      throw new TollboothInputError('invalid_permit');
    }
    seenIds.add(parsedId);
    slipIds.push(parsedId);
  }
  const signatures: Hex[] = [];
  for (const sig of rec.signatures) {
    signatures.push(parseSignatureHex(sig));
  }
  const paymentAmount = parsePositiveDecimalOrInt(rec.paymentAmount);
  if (!paymentAmount) throw new TollboothInputError('invalid_permit');
  const merchant = parseAddressField(rec.merchant);
  const changeReceiver = parseAddressField(rec.changeReceiver);
  const newChangeSigner = parseAddressField(rec.newChangeSigner);

  return {
    kind: 'combine',
    ...(vault !== undefined ? { vault } : {}),
    slipIds,
    signatures,
    paymentAmount,
    merchant,
    changeReceiver,
    newChangeSigner,
    ...(relayer !== undefined ? { relayer } : {}),
    deadline,
  };
}

function tryDecodeJsonPermitHeader(raw: string): { isJson: boolean; value?: unknown } {
  const trimmed = raw.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      return { isJson: true, value: JSON.parse(trimmed) };
    } catch {
      throw new TollboothInputError('invalid_permit');
    }
  }
  if (trimmed.startsWith('b64:')) {
    try {
      const decoded = new TextDecoder().decode(voiceBase64UrlToBytes(trimmed.slice(4)));
      return { isJson: true, value: JSON.parse(decoded.trim()) };
    } catch {
      throw new TollboothInputError('invalid_permit');
    }
  }
  if (!/^https?:/i.test(trimmed) && !trimmed.startsWith('slip_') && !trimmed.includes('#')) {
    try {
      const decoded = new TextDecoder().decode(voiceBase64UrlToBytes(trimmed));
      if (decoded.trim().startsWith('{') || decoded.trim().startsWith('[')) {
        return { isJson: true, value: JSON.parse(decoded.trim()) };
      }
    } catch {
      // Not a base64 JSON envelope; fall through to slip URL validation
    }
  }
  return { isJson: false };
}

function resolveVaultTagFromInput(
  rawVault: 'v33' | 'v32' | Address | string | undefined,
  fallback: 'v33' | 'v32',
): 'v33' | 'v32' {
  if (!rawVault) return fallback;
  if (rawVault === 'v33' || rawVault === 'v32') return rawVault;
  const tag = vaultTagForAddress(rawVault);
  if (tag === 'v33' || tag === 'v32') return tag;
  throw new TollboothInputError('invalid_permit');
}

// ============================================================================
// Default Watch-Only Relay Settler (`C1.7`)
// ============================================================================

export function createDefaultRelaySettler(options: {
  relayUrls?: readonly string[];
  partnerApiKey?: string;
  fetchFn?: typeof fetch;
}): (req: TollboothSettleRequest) => Promise<TollboothSettleResult> {
  const gateways = options.relayUrls?.length ? [...options.relayUrls] : [WORKER_RELAY_GATEWAY];
  const fetchImpl = options.fetchFn ?? globalThis.fetch;
  let primaryOrigin: string | null = null;
  try {
    primaryOrigin = new URL(gateways[0]!).origin.toLowerCase();
  } catch {
    primaryOrigin = null;
  }

  return async (req: TollboothSettleRequest): Promise<TollboothSettleResult> => {
    const endpointPath =
      req.mode === 'cash'
        ? '/api/relay/cash'
        : req.mode === 'split'
          ? '/api/relay/split'
          : '/api/relay/rearrange';

    let lastError = 'Relay settlement failed';
    let lastStatus: number | undefined;
    let sawIndeterminate = false;

    for (let idx = 0; idx < gateways.length; idx++) {
      const base = gateways[idx]!;
      const cleanBase = base.replace(/\/+$/, '');
      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
        Origin: CANONICAL_SHARE_ORIGIN,
      };
      if (options.partnerApiKey && primaryOrigin) {
        try {
          if (new URL(cleanBase).origin.toLowerCase() === primaryOrigin) {
            headers[X_CRYPTOSLIP_PARTNER_KEY_HEADER] = options.partnerApiKey;
          }
        } catch {
          // Never send partner API key to an unparseable URL
        }
      }

      try {
        const resp = await fetchImpl(`${cleanBase}${endpointPath}`, {
          method: 'POST',
          headers,
          body: JSON.stringify(req.relayBody),
          redirect: 'error',
        });
        lastStatus = resp.status;
        const data = (await resp.json().catch(() => ({}))) as {
          txHash?: string;
          error?: string;
        };
        if (resp.ok && data.txHash && /^0x[0-9a-fA-F]{64}$/.test(data.txHash)) {
          return { txHash: data.txHash.toLowerCase() as Hex };
        }
        lastError = data.error || `Relay HTTP ${resp.status}`;

        // HTTP 451 is always final (never fail over)
        if (resp.status === 451) {
          throw new RelaySettlementError(lastError, {
            definitePreBroadcast: idx === 0 && !sawIndeterminate,
            status: 451,
          });
        }
        // Deterministic 4xx excluding 408/429 stops failover
        if (resp.status >= 400 && resp.status < 500 && resp.status !== 408 && resp.status !== 429) {
          throw new RelaySettlementError(lastError, {
            definitePreBroadcast: idx === 0 && !sawIndeterminate,
            status: resp.status,
          });
        }
        sawIndeterminate = true;
      } catch (err) {
        if (err instanceof RelaySettlementError) throw err;
        sawIndeterminate = true;
        lastError = err instanceof Error ? err.message : 'Relay network error';
      }
    }

    throw new RelaySettlementError(lastError, {
      definitePreBroadcast: false,
      status: lastStatus,
    });
  };
}

export function encodeReceiptHeaderValue(receipt: PaymentReceiptBundleV1): string {
  return voiceBytesToBase64Url(new TextEncoder().encode(JSON.stringify(receipt)));
}

export function decodeReceiptHeaderValue(headerVal: string): PaymentReceiptBundleV1 {
  const json = new TextDecoder().decode(voiceBase64UrlToBytes(headerVal.trim()));
  return JSON.parse(json) as PaymentReceiptBundleV1;
}

function delayMs(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// ============================================================================
// Path B Active-Only EIP-712 Spam Filter (`C4.1`)
// ============================================================================

async function verifyPermitSignatureForActiveSlip(params: {
  publicClient: TollboothPublicClient;
  expectedSigner: Address;
  domain: Record<string, unknown>;
  types: Record<string, readonly { name: string; type: string }[]>;
  primaryType: string;
  message: Record<string, unknown>;
  signature: Hex;
  allowPacked130?: boolean;
}): Promise<boolean> {
  let sigToCheck = params.signature;
  // CashPermit supports 130-byte packed `permitSig[0:65] || referralConsentSig[65:130]`
  if (params.allowPacked130 && sigToCheck.length === 2 + 260) {
    sigToCheck = `0x${sigToCheck.slice(2, 132)}` as Hex;
  }

  try {
    const recovered = await recoverTypedDataAddress({
      domain: params.domain as any,
      types: params.types as any,
      primaryType: params.primaryType,
      message: params.message as any,
      signature: sigToCheck,
    });
    if (recovered.toLowerCase() === params.expectedSigner.toLowerCase()) {
      return true;
    }
  } catch {
    // Fall through to ERC-1271 check if available
  }

  if (typeof params.publicClient.verifyTypedData === 'function') {
    try {
      return await params.publicClient.verifyTypedData({
        address: params.expectedSigner,
        domain: params.domain,
        types: params.types,
        primaryType: params.primaryType,
        message: params.message,
        signature: sigToCheck,
      });
    } catch {
      return false;
    }
  }
  return false;
}

// ============================================================================
// Watch-Only HTTP `402` Tollbooth Factory (`createCryptoSlipTollbooth`)
// ============================================================================

export function createCryptoSlipTollbooth(config: CryptoSlipTollboothConfig) {
  if (!config || typeof config !== 'object') {
    throw new TollboothConfigError('CONFIG_INVALID', 'Tollbooth config must be an object');
  }
  const rawConfig = config as unknown as Record<string, unknown>;
  if ('replayGuard' in rawConfig && rawConfig.replayGuard !== undefined) {
    throw new TollboothConfigError(
      'REPLAY_GUARD_REPLACED',
      'replayGuard has been replaced by replayStore (PaymentReplayStore) in @cryptoslip/sdk 2.0',
    );
  }
  if ('verifySettledTxOnChain' in rawConfig && rawConfig.verifySettledTxOnChain === false) {
    throw new TollboothConfigError(
      'UNSAFE_OPTION_REMOVED',
      'verifySettledTxOnChain: false is removed; on-chain confirmation is always enforced',
    );
  }

  if (typeof config.merchantAddress !== 'string' || !isAddress(config.merchantAddress)) {
    throw new TollboothConfigError(
      'MERCHANT_INVALID',
      'Tollbooth merchantAddress must be a valid Base wallet or Safe address',
    );
  }
  const merchantAddress = getAddress(config.merchantAddress);
  if (BLOCKED_PAYMENT_TARGETS.has(merchantAddress.toLowerCase())) {
    throw new TollboothConfigError(
      'MERCHANT_BLOCKED',
      `Tollbooth merchantAddress ${merchantAddress} is a blocked protocol/token contract or compromised key`,
    );
  }
  if (typeof config.minNetAmount !== 'bigint' || config.minNetAmount <= 0n) {
    throw new TollboothConfigError('MIN_AMOUNT_INVALID', 'Tollbooth minNetAmount must be strictly positive');
  }

  if (config.merchantLabel !== undefined) {
    validateMerchantLabel(config.merchantLabel);
  }
  const appOrigin =
    config.appOrigin !== undefined ? validateAppOrigin(config.appOrigin) : CANONICAL_SHARE_ORIGIN;

  const maxProofAgeSec = config.maxProofAgeSec ?? 3600;
  if (!Number.isSafeInteger(maxProofAgeSec) || maxProofAgeSec < 60 || maxProofAgeSec > 604_800) {
    throw new TollboothConfigError('PROOF_AGE_INVALID', 'maxProofAgeSec must be between 60 and 604800');
  }

  const settlementTimeoutMs = config.settlementTimeoutMs ?? 60_000;
  if (
    !Number.isSafeInteger(settlementTimeoutMs) ||
    settlementTimeoutMs < 5_000 ||
    settlementTimeoutMs > 600_000
  ) {
    throw new TollboothConfigError(
      'TIMEOUT_INVALID',
      'settlementTimeoutMs must be between 5000 and 600000',
    );
  }

  const settlementPollMs = config.settlementPollMs ?? 1_000;
  if (
    !Number.isSafeInteger(settlementPollMs) ||
    settlementPollMs < 200 ||
    settlementPollMs > 10_000
  ) {
    throw new TollboothConfigError('POLL_INVALID', 'settlementPollMs must be between 200 and 10000');
  }

  const minConfirmations = config.minConfirmations ?? 0;
  if (!Number.isSafeInteger(minConfirmations) || minConfirmations < 0 || minConfirmations > 64) {
    throw new TollboothConfigError(
      'CONFIRMATIONS_INVALID',
      'minConfirmations must be an integer between 0 and 64',
    );
  }

  const replayStore = config.replayStore ?? getProcessReplayStore();
  if (
    !replayStore ||
    (replayStore.scope !== 'process' && replayStore.scope !== 'shared') ||
    typeof replayStore.tryAcquire !== 'function' ||
    typeof replayStore.commit !== 'function' ||
    typeof replayStore.release !== 'function'
  ) {
    throw new TollboothConfigError(
      'REPLAY_STORE_INVALID',
      'replayStore must implement PaymentReplayStore with scope "process" or "shared"',
    );
  }

  let asset: SdkAssetSymbol;
  try {
    asset = normalizeSdkAsset(config.asset ?? 'USDC');
  } catch {
    throw new TollboothConfigError('ASSET_INVALID', 'Unsupported asset configured for tollbooth');
  }
  if (config.vault !== undefined && config.vault !== 'v33' && config.vault !== 'v32') {
    throw new TollboothConfigError('VAULT_INVALID', 'vault must be "v33" or "v32"');
  }
  const defaultVaultTag: 'v33' | 'v32' = config.vault ?? 'v33';
  const feeMode = config.feeMode ?? 'payer_gross_up';
  const requireNoTakeBack = config.requireNoTakeBack ?? true;
  const replayStatusCode = config.replayStatusCode ?? 409;
  const nowSec = config.nowSec ?? (() => Math.floor(Date.now() / 1000));
  const settler =
    config.settler ??
    createDefaultRelaySettler({
      relayUrls: config.relayUrls,
      partnerApiKey: config.partnerApiKey,
      fetchFn: config.fetchFn,
    });

  function reportError(err: unknown, code: string): void {
    try {
      config.onError?.(err, { code });
    } catch {
      // Never let telemetry hook crash request handling
    }
  }

  const reportStoreError = (err: unknown, info: { code: string }): void => {
    reportError(err, info.code);
  };

  function computeChallenge(minNetAmount: bigint, orderId?: string): CryptoSlipChallengeDescriptor {
    const vaultAddr = VAULTS[defaultVaultTag].address;
    const { grossRequired } = computeFeeThresholds(minNetAmount, feeMode);
    const decimals = decimalsForAsset(asset);
    // F-FEE-201 fix: pass minNetAmount (NOT grossRequired) because buildPopupCheckoutUrl applies gross-up when feeMode==='gross'
    const humanAmount = Number(formatUnits(minNetAmount, decimals));

    const checkoutUrl = buildPopupCheckoutUrl({
      recipientAddress: merchantAddress,
      amount: humanAmount,
      asset,
      feeMode: feeMode === 'merchant_absorbs' ? 'net' : 'gross',
      orderId,
      merchantName: config.merchantLabel,
      appOrigin,
    });
    const posUrl = buildWatchOnlyPosUrl({
      merchantAddress,
      asset,
      feeMode: feeMode === 'merchant_absorbs' ? 'net' : 'gross',
      merchantName: config.merchantLabel,
      origin: appOrigin,
    });

    return {
      version: 1,
      scheme: 'cryptoslip-v32',
      chainId: BASE_CHAIN_ID,
      vault: defaultVaultTag,
      vaultAddress: vaultAddr,
      recipient: merchantAddress,
      asset,
      minNetAmount: minNetAmount.toString(10),
      grossAmountRequired: grossRequired.toString(10),
      requireNoTakeBack,
      checkoutUrl,
      posUrl,
      builderCode: DEFAULT_CRYPTOSLIP_BUILDER_CODE,
      ...(config.merchantLabel ? { merchantLabel: config.merchantLabel } : {}),
      ...(orderId ? { orderId } : {}),
    };
  }

  function buildChallengeHeaders(
    challenge: CryptoSlipChallengeDescriptor | undefined,
    errorCode?: string,
    extraHeaders?: Record<string, string>,
  ): Record<string, string> {
    const out: Record<string, string> = {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
    };
    if (challenge) {
      const realm = sanitizeWwwAuthRealm(config.merchantLabel || 'CryptoSLIP');
      const wwwAuth = [
        `CryptoSlip realm="${realm}"`,
        `chainId="${challenge.chainId}"`,
        `vault="${challenge.vaultAddress}"`,
        `recipient="${challenge.recipient}"`,
        `asset="${challenge.asset}"`,
        `minNetAmount="${challenge.minNetAmount}"`,
        `grossAmountRequired="${challenge.grossAmountRequired}"`,
        `checkoutUrl="${challenge.checkoutUrl}"`,
      ].join(', ');
      out['WWW-Authenticate'] = wwwAuth;
      out[X_CRYPTOSLIP_ACCEPT_HEADER] = escapeJsonNonAscii(JSON.stringify(challenge));
    }
    if (errorCode) {
      out[X_CRYPTOSLIP_ERROR_HEADER] = errorCode;
    }
    if (extraHeaders) {
      for (const [k, v] of Object.entries(extraHeaders)) {
        out[k] = v;
      }
    }
    return out;
  }

  function buildErrorOrChallengeResponse(
    status: number,
    challenge: CryptoSlipChallengeDescriptor | undefined,
    errorCode: string,
    extraBody?: Record<string, unknown>,
    extraHeaders?: Record<string, string>,
  ): Response {
    const body: Record<string, unknown> = {
      ok: false,
      code: errorCode,
      error: fixedErrorMessage(errorCode),
      ...extraBody,
      ...(challenge ? { accept: challenge } : {}),
    };
    return new Response(JSON.stringify(body), {
      status,
      headers: buildChallengeHeaders(challenge, errorCode, extraHeaders),
    });
  }

  function buildAlreadyUsedResponse(
    challenge: CryptoSlipChallengeDescriptor,
    storedReceipt: PaymentReceiptBundleV1 | undefined,
    callerAuthorized: boolean,
  ): Response {
    const extraHeaders: Record<string, string> = {};
    if (callerAuthorized && storedReceipt) {
      extraHeaders[X_PAYMENT_RECEIPT_HEADER] = encodeReceiptHeaderValue(storedReceipt);
    }
    return buildErrorOrChallengeResponse(
      replayStatusCode,
      challenge,
      'already_used',
      undefined,
      extraHeaders,
    );
  }

  async function readSlipAndNonce(vaultAddr: Address, slipId: bigint) {
    const [slipRaw, nonceRaw] = await Promise.all([
      config.publicClient.readContract({
        address: vaultAddr,
        abi: CRYPTO_SLIP_VAULT_V32_ABI,
        functionName: 'slips',
        args: [slipId],
      }),
      config.publicClient.readContract({
        address: vaultAddr,
        abi: CRYPTO_SLIP_VAULT_V32_ABI,
        functionName: 'nonces',
        args: [slipId],
      }),
    ]);
    const parsed = parseSlipRecordTuple(slipRaw);
    if (!parsed) {
      throw new Error('Malformed on-chain slips() tuple');
    }
    return {
      ...parsed,
      nonce: BigInt(nonceRaw as bigint | number),
    };
  }

  async function bestEffortRecordServedSlips(
    vaultAddr: Address,
    slipIds: readonly string[],
    record: PaymentReplayRecord,
    ttlSec: number,
  ): Promise<void> {
    const vLower = vaultAddr.toLowerCase();
    for (const id of slipIds) {
      const key = `slip:${vLower}:${BigInt(id).toString(10)}`;
      try {
        const acq = await replayStore.tryAcquire(key, { leaseSec: 30 });
        if (acq.state === 'acquired') {
          await replayStore.commit(key, acq.lease, record, { ttlSec });
        }
      } catch (err) {
        reportError(err, 'replay_store_secondary_commit_failed');
      }
    }
  }

  async function verifyRequest(request: Request): Promise<TollboothVerificationResult> {
    let challenge: CryptoSlipChallengeDescriptor | undefined;
    try {
      // ---- C2 Step 1 (C6.2): Price resolution ----
      let minNetAmount = config.minNetAmount;
      if (config.resolveMinNetAmount) {
        try {
          minNetAmount = await config.resolveMinNetAmount(request);
        } catch (err) {
          reportError(err, 'pricing_failed');
          return {
            ok: false,
            response: buildErrorOrChallengeResponse(500, undefined, 'pricing_failed'),
          };
        }
        if (typeof minNetAmount !== 'bigint' || minNetAmount <= 0n) {
          reportError(new Error('resolveMinNetAmount returned non-positive value'), 'invalid_price');
          return {
            ok: false,
            response: buildErrorOrChallengeResponse(500, undefined, 'invalid_price'),
          };
        }
      }

      // ---- C2 Step 2 (C5.2–C5.3): Merchant-authoritative order resolution ----
      let orderId: string | undefined;
      if (config.resolveOrderId) {
        let rawResolved: string | undefined;
        try {
          rawResolved = await config.resolveOrderId(request);
        } catch (err) {
          reportError(err, 'order_id_invalid');
          return {
            ok: false,
            response: buildErrorOrChallengeResponse(500, undefined, 'order_id_invalid'),
          };
        }
        if (rawResolved !== undefined) {
          const normalized = normalizeOrderId(rawResolved);
          if (!normalized) {
            reportError(new Error('resolveOrderId returned invalid orderId'), 'order_id_invalid');
            return {
              ok: false,
              response: buildErrorOrChallengeResponse(500, undefined, 'order_id_invalid'),
            };
          }
          orderId = normalized;
        }

        const headerOrder = request.headers.get(X_ORDER_ID_HEADER);
        if (headerOrder !== null) {
          const normalizedHeader = normalizeOrderId(headerOrder);
          if (!normalizedHeader) {
            return {
              ok: false,
              response: buildErrorOrChallengeResponse(400, undefined, 'invalid_order_id'),
            };
          }
          if (orderId === undefined || normalizedHeader !== orderId) {
            return {
              ok: false,
              response: buildErrorOrChallengeResponse(400, undefined, 'order_id_mismatch'),
            };
          }
        }
      }

      challenge = computeChallenge(minNetAmount, orderId);
      const thresholds = computeFeeThresholds(minNetAmount, feeMode);
      const expectedTokenAddress = assetAddress(asset).toLowerCase();

      // ---- C2 Step 3: Header presence check (0 RPCs) ----
      const rawSlipDirect =
        request.headers.get(X_SLIP_HEADER) ?? request.headers.get('x-payment-slip');
      const rawAuth = request.headers.get('authorization') ?? '';
      const hasCryptoSlipAuth = /^CryptoSlip(?:\s|$)/i.test(rawAuth);
      const rawSlipHeader =
        rawSlipDirect !== null
          ? rawSlipDirect.trim()
          : hasCryptoSlipAuth
            ? rawAuth.replace(/^CryptoSlip(?:\s+|$)/i, '').trim()
            : null;

      const rawTxHeader =
        request.headers.get(X_PAYMENT_TX_HEADER) ?? request.headers.get('x-tx-hash');
      const hasSlipHeader = rawSlipDirect !== null || hasCryptoSlipAuth;
      const hasTxHeader = rawTxHeader !== null;

      if (!hasSlipHeader && !hasTxHeader) {
        return {
          ok: false,
          response: buildErrorOrChallengeResponse(402, challenge, 'payment_required'),
        };
      }

      // ---- C2 Step 4: Pure syntax & shape validation (0 RPCs, BEFORE store gate!) ----
      type ParsedPath =
        | { kind: 'C'; txHash: Hex; payer: Address; payerSig: Hex }
        | { kind: 'A'; slipVaultTag: 'v33' | 'v32'; slipId: string; claimKey: Hex; resumeHeader?: string }
        | { kind: 'B'; slipVaultTag: 'v33' | 'v32'; permit: InboundSignedPermitPayload; slipIds: string[]; resumeHeader?: string };

      let parsedPath: ParsedPath;
      const resumeHeader = (request.headers.get(X_PAYMENT_RESUME_HEADER) || '').trim() || undefined;

      if (!hasSlipHeader) {
        const cleanTx = String(rawTxHeader ?? '').trim();
        if (!/^0x[0-9a-fA-F]{64}$/.test(cleanTx)) {
          return {
            ok: false,
            response: buildErrorOrChallengeResponse(400, challenge, 'invalid_tx_proof'),
          };
        }
        const rawPayer = (request.headers.get(X_PAYMENT_PAYER_HEADER) || '').trim();
        const rawPayerSig = (request.headers.get(X_PAYMENT_PAYER_SIGNATURE_HEADER) || '').trim();
        if (!rawPayer || !rawPayerSig) {
          return {
            ok: false,
            response: buildErrorOrChallengeResponse(402, challenge, 'payer_proof_required'),
          };
        }
        if (
          !isAddress(rawPayer) ||
          !isHex(rawPayerSig) ||
          rawPayerSig.length < 132 ||
          rawPayerSig.length % 2 !== 0
        ) {
          return {
            ok: false,
            response: buildErrorOrChallengeResponse(400, challenge, 'invalid_payer_proof'),
          };
        }
        parsedPath = {
          kind: 'C',
          txHash: cleanTx.toLowerCase() as Hex,
          payer: getAddress(rawPayer),
          payerSig: rawPayerSig,
        };
      } else {
        const slipStr = rawSlipHeader ?? '';
        if (!slipStr) {
          return {
            ok: false,
            response: buildErrorOrChallengeResponse(400, challenge, 'invalid_slip'),
          };
        }
        const decodedJson = tryDecodeJsonPermitHeader(slipStr);
        if (decodedJson.isJson) {
          const permit = parseInboundPermit(decodedJson.value);
          const slipVaultTag = resolveVaultTagFromInput(permit.vault, defaultVaultTag);
          const slipIds =
            permit.kind === 'combine' ? permit.slipIds.map(String) : [String(permit.slipId)];
          parsedPath = {
            kind: 'B',
            slipVaultTag,
            permit,
            slipIds,
            resumeHeader,
          };
        } else {
          let parsedLink: ReturnType<typeof parseSlipUrl>;
          try {
            assertFragmentSafeUrl(slipStr);
            parsedLink = parseSlipUrl(slipStr);
          } catch {
            return {
              ok: false,
              response: buildErrorOrChallengeResponse(400, challenge, 'invalid_slip'),
            };
          }
          if (
            !parsedLink ||
            !parsedLink.claimKey ||
            (parsedLink.vault !== 'v33' && parsedLink.vault !== 'v32') ||
            !/^[1-9]\d{0,77}$/.test(parsedLink.id)
          ) {
            return {
              ok: false,
              response: buildErrorOrChallengeResponse(400, challenge, 'invalid_slip'),
            };
          }
          parsedPath = {
            kind: 'A',
            slipVaultTag: parsedLink.vault,
            slipId: parsedLink.id,
            claimKey: parsedLink.claimKey as Hex,
            resumeHeader,
          };
        }
      }

      // ---- C2 Step 5: Store gate (0 RPCs) ----
      if (replayStore.scope === 'process' && config.singleProcess !== true) {
        return {
          ok: false,
          response: buildErrorOrChallengeResponse(503, challenge, 'replay_store_required'),
        };
      }

      // ---- C2 Step 6 (C1.5): Client completeness check (0 RPCs) ----
      const pc = config.publicClient;
      if (
        !pc ||
        typeof pc.getChainId !== 'function' ||
        typeof pc.getBlock !== 'function' ||
        typeof pc.readContract !== 'function' ||
        typeof pc.getTransactionReceipt !== 'function' ||
        (asset === 'ETH' && typeof pc.getTransaction !== 'function') ||
        (minConfirmations > 0 && typeof pc.getBlockNumber !== 'function')
      ) {
        reportError(new Error('Tollbooth publicClient missing required chain methods'), 'client_incomplete');
        return {
          ok: false,
          response: buildErrorOrChallengeResponse(500, challenge, 'client_incomplete'),
        };
      }

      // ======================================================================
      // PATH C: Signed Transaction-Hash Proof (`C3.2–C3.11`)
      // ======================================================================
      if (parsedPath.kind === 'C') {
        const { txHash, payer, payerSig } = parsedPath;
        const payerLower = payer.toLowerCase();

        // C3.2: Local EOA signature pre-check (0 RPC amplification)
        const proofMsg = buildPaymentProofMessage({ merchant: merchantAddress, txHash, orderId });
        let payerProofVerified = false;
        try {
          const recovered = await recoverMessageAddress({
            message: proofMsg,
            signature: payerSig,
          });
          if (recovered.toLowerCase() === payerLower) {
            payerProofVerified = true;
          }
        } catch {
          // Will check ERC-1271 if publicClient.verifyMessage is available
        }
        if (!payerProofVerified && typeof pc.verifyMessage !== 'function') {
          return {
            ok: false,
            response: buildErrorOrChallengeResponse(402, challenge, 'invalid_payer_proof'),
          };
        }

        // C3.3: Chain ID
        let chainId: number;
        try {
          chainId = Number(await pc.getChainId());
        } catch (err) {
          reportError(err, 'wrong_chain');
          return {
            ok: false,
            response: buildErrorOrChallengeResponse(402, challenge, 'wrong_chain'),
          };
        }
        if (chainId !== BASE_CHAIN_ID) {
          return {
            ok: false,
            response: buildErrorOrChallengeResponse(402, challenge, 'wrong_chain'),
          };
        }

        // C3.4: Transaction receipt + confirmed block header
        let txReceipt: PaymentReceiptTxReceiptLike;
        try {
          txReceipt = await pc.getTransactionReceipt({ hash: txHash });
        } catch (err) {
          reportError(err, 'invalid_tx_proof');
          return {
            ok: false,
            response: buildErrorOrChallengeResponse(402, challenge, 'invalid_tx_proof'),
          };
        }
        const txOk =
          txReceipt &&
          (txReceipt.status === 'success' || txReceipt.status === 1 || txReceipt.status === '0x1');
        if (!txOk) {
          return {
            ok: false,
            response: buildErrorOrChallengeResponse(402, challenge, 'invalid_tx_proof'),
          };
        }

        const blockNum = Number(txReceipt.blockNumber);
        if (!Number.isSafeInteger(blockNum) || blockNum < 0) {
          return {
            ok: false,
            response: buildErrorOrChallengeResponse(402, challenge, 'block_unavailable'),
          };
        }

        let blockTs: number;
        try {
          const blockObj = await pc.getBlock({ blockNumber: BigInt(blockNum) });
          blockTs = Number(blockObj?.timestamp);
        } catch (err) {
          reportError(err, 'block_unavailable');
          return {
            ok: false,
            response: buildErrorOrChallengeResponse(402, challenge, 'block_unavailable'),
          };
        }
        if (!Number.isSafeInteger(blockTs) || blockTs <= 0) {
          return {
            ok: false,
            response: buildErrorOrChallengeResponse(402, challenge, 'block_unavailable'),
          };
        }

        // C3.5: Proof age & store retention window
        const now = Math.floor(nowSec());
        if (
          blockTs > now + 120 ||
          now - blockTs > maxProofAgeSec ||
          (typeof replayStore.retainedSinceSec === 'number' && blockTs < replayStore.retainedSinceSec)
        ) {
          return {
            ok: false,
            response: buildErrorOrChallengeResponse(402, challenge, 'proof_too_old'),
          };
        }

        // C3.6: Confirmation depth
        if (minConfirmations > 0) {
          let headBlock: number;
          try {
            headBlock = Number(await pc.getBlockNumber!());
          } catch (err) {
            reportError(err, 'not_confirmed');
            return {
              ok: false,
              response: buildErrorOrChallengeResponse(402, challenge, 'not_confirmed'),
            };
          }
          if (
            !Number.isSafeInteger(headBlock) ||
            headBlock < blockNum ||
            headBlock - blockNum < minConfirmations
          ) {
            return {
              ok: false,
              response: buildErrorOrChallengeResponse(402, challenge, 'not_confirmed'),
            };
          }
        }

        // C3.7: Multi-match candidate evaluation across all 5 paying types & both vaults
        let txInfo: { from?: Address | string; to?: Address | string | null; value?: bigint } | null =
          null;
        if (asset === 'ETH') {
          try {
            txInfo = await pc.getTransaction!({ hash: txHash });
          } catch (err) {
            reportError(err, 'invalid_tx_proof');
            return {
              ok: false,
              response: buildErrorOrChallengeResponse(402, challenge, 'invalid_tx_proof'),
            };
          }
        }

        const rawCandidates = findPaymentsInTransaction({
          receipt: txReceipt,
          tx: txInfo,
          txHash,
          asset,
          recipient: merchantAddress,
        });

        let anyValidForAssetRecipient = false;
        const payerMatched: Array<PaymentMatch & { grossAmount: bigint; feeAmount: bigint }> = [];

        for (const cand of rawCandidates) {
          const checked = await verifyPaymentMatchOnChain({
            publicClient: pc,
            receipt: txReceipt,
            match: cand,
            asset,
            recipient: merchantAddress,
          });
          if (!checked.ok) continue;
          anyValidForAssetRecipient = true;
          const matchesPayer =
            cand.settlementType === 'direct_transfer'
              ? checked.match.payer?.toLowerCase() === payerLower
              : checked.claimSigners.some((addr) => addr.toLowerCase() === payerLower);
          if (matchesPayer) {
            payerMatched.push({ ...checked.match, payer });
          }
        }

        if (!anyValidForAssetRecipient) {
          return {
            ok: false,
            response: buildErrorOrChallengeResponse(402, challenge, 'invalid_tx_proof'),
          };
        }
        if (payerMatched.length === 0) {
          return {
            ok: false,
            response: buildErrorOrChallengeResponse(402, challenge, 'payer_mismatch'),
          };
        }

        // Deferred ERC-1271 verification if EOA local recovery did not match
        if (!payerProofVerified) {
          let ok1271 = false;
          try {
            ok1271 = await pc.verifyMessage!({
              address: payer,
              message: proofMsg,
              signature: payerSig,
            });
          } catch {
            ok1271 = false;
          }
          if (!ok1271) {
            return {
              ok: false,
              response: buildErrorOrChallengeResponse(402, challenge, 'invalid_payer_proof'),
            };
          }
        }

        // C3.8: Qualifying-match net-floor filter (C1.6)
        const qualifying = payerMatched.filter(
          (m) => m.netAmount >= requiredNetForSettlementType(m.settlementType, thresholds),
        );
        if (qualifying.length === 0) {
          return {
            ok: false,
            response: buildErrorOrChallengeResponse(402, challenge, 'insufficient_net_amount'),
          };
        }

        // C3.9: Linearize strictly on `'serve:' + paymentKey` (never blocked by pending `slip:` keys)
        let chosenMatch: (PaymentMatch & { grossAmount: bigint; feeAmount: bigint }) | null = null;
        let serveKey = '';
        let serveLease = '';
        let sawInFlight = false;
        let firstSettledReceipt: PaymentReceiptBundleV1 | undefined;

        for (const match of qualifying) {
          const key = `serve:${match.paymentKey}`;
          let acq;
          try {
            acq = await replayStore.tryAcquire(key, { leaseSec: 60 });
          } catch (err) {
            reportError(err, 'replay_store_unavailable');
            return {
              ok: false,
              response: buildErrorOrChallengeResponse(503, challenge, 'replay_store_unavailable'),
            };
          }
          if (acq.state === 'acquired') {
            chosenMatch = match;
            serveKey = key;
            serveLease = acq.lease;
            break;
          }
          if (acq.state === 'in_flight') {
            sawInFlight = true;
          } else if (acq.state === 'settled' && !firstSettledReceipt) {
            firstSettledReceipt = acq.record.receipt;
          }
        }

        if (!chosenMatch) {
          if (sawInFlight) {
            return {
              ok: false,
              response: buildErrorOrChallengeResponse(replayStatusCode, challenge, 'tx_in_flight'),
            };
          }
          // C7: Path C caller ownership already verified via off-chain X-Payment-Payer-Signature
          return {
            ok: false,
            response: buildAlreadyUsedResponse(challenge, firstSettledReceipt, true),
          };
        }

        // C3.10: Build/sign verified receipt (release serve lease if signer throws)
        let receipt: PaymentReceiptBundleV1;
        try {
          const issued = await issueReceiptFromVerifiedMatch({
            createBundle: createSignedPaymentReceipt,
            match: chosenMatch,
            txHash,
            blockNumber: blockNum,
            blockTimestamp: blockTs,
            asset,
            recipient: merchantAddress,
            merchantLabel: config.merchantLabel,
            orderId,
            signer: config.receiptSigner,
          });
          receipt = issued.bundle;
        } catch (err) {
          try {
            await replayStore.release(serveKey, serveLease);
          } catch (relErr) {
            reportError(relErr, 'replay_store_release_failed');
          }
          reportError(err, 'internal_error');
          return {
            ok: false,
            response: buildErrorOrChallengeResponse(500, challenge, 'internal_error'),
          };
        }

        // C3.11: Commit `'serve:' + paymentKey` as sole linearization point
        const serveTtlSec = Math.max(86_400, maxProofAgeSec + 600);
        let serveRecord: PaymentReplayRecord;
        let committed = false;
        try {
          serveRecord = {
            status: 'served',
            path: 'C',
            paymentKey: chosenMatch.paymentKey,
            txHash,
            receipt,
            ...(orderId ? { orderId } : {}),
            at: Math.floor(nowSec()),
          };
          committed = await replayStore.commit(serveKey, serveLease, serveRecord, {
            ttlSec: serveTtlSec,
          });
        } catch (err) {
          try {
            await replayStore.release(serveKey, serveLease);
          } catch (relErr) {
            reportError(relErr, 'replay_store_release_failed');
          }
          reportError(err, 'replay_store_unavailable');
          return {
            ok: false,
            response: buildErrorOrChallengeResponse(503, challenge, 'replay_store_unavailable'),
          };
        }

        if (!committed) {
          return {
            ok: false,
            response: buildErrorOrChallengeResponse(replayStatusCode, challenge, 'tx_in_flight'),
          };
        }

        // Best-effort secondary slip key recording after `'serve:'` committed true
        if (chosenMatch.slipIds.length > 0) {
          await bestEffortRecordServedSlips(
            VAULTS[chosenMatch.vault].address,
            chosenMatch.slipIds,
            serveRecord,
            serveTtlSec,
          );
        }

        const effectiveMinNet = requiredNetForSettlementType(chosenMatch.settlementType, thresholds);
        return {
          ok: true,
          context: {
            receipt,
            paymentKey: chosenMatch.paymentKey,
            confirmed: true,
            payer,
            slipId: chosenMatch.settlementType === 'direct_transfer' ? '0' : (chosenMatch.slipIds[0] ?? '0'),
            txHash,
            asset,
            vault: chosenMatch.vault,
            grossAmount: chosenMatch.grossAmount,
            feeAmount: chosenMatch.feeAmount,
            netAmount: chosenMatch.netAmount,
            minNetAmountRequired: effectiveMinNet,
            overpaidNetAmount:
              chosenMatch.netAmount > effectiveMinNet ? chosenMatch.netAmount - effectiveMinNet : 0n,
            ...(orderId ? { orderId } : {}),
          },
        };
      }

      // ======================================================================
      // PATHS A & B: Slip Link or Signed Permit (`C4.1–C4.9`)
      // ======================================================================
      const pathTag: 'A' | 'B' = parsedPath.kind;
      const slipVaultTag = parsedPath.slipVaultTag;
      const slipVaultAddr = VAULTS[slipVaultTag].address;
      const slipIdsStr = parsedPath.kind === 'A' ? [parsedPath.slipId] : parsedPath.slipIds;
      const slipStoreKeys = slipIdsStr.map(
        (id) => `slip:${slipVaultAddr.toLowerCase()}:${BigInt(id).toString(10)}`,
      );
      const expectedSettlementType: PayingSettlementType =
        parsedPath.kind === 'A'
          ? 'claim'
          : parsedPath.permit.kind === 'split'
            ? 'split_pay'
            : parsedPath.permit.kind === 'combine'
              ? 'combine_pay'
              : 'claim';

      // C4.1: Chain ID + on-chain slip state read
      let chainId: number;
      try {
        chainId = Number(await pc.getChainId());
      } catch (err) {
        reportError(err, 'wrong_chain');
        return {
          ok: false,
          response: buildErrorOrChallengeResponse(402, challenge, 'wrong_chain'),
        };
      }
      if (chainId !== BASE_CHAIN_ID) {
        return {
          ok: false,
          response: buildErrorOrChallengeResponse(402, challenge, 'wrong_chain'),
        };
      }

      let onChainSlips: Array<Awaited<ReturnType<typeof readSlipAndNonce>>>;
      try {
        onChainSlips = await Promise.all(
          slipIdsStr.map((id) => readSlipAndNonce(slipVaultAddr, BigInt(id))),
        );
      } catch (err) {
        reportError(err, 'settlement_failed');
        return {
          ok: false,
          response: buildErrorOrChallengeResponse(402, challenge, 'settlement_failed'),
        };
      }

      // Path A off-chain claimKey ownership proof (works both before and after settlement!)
      if (parsedPath.kind === 'A') {
        let derivedClaimAddr: Address;
        try {
          derivedClaimAddr = privateKeyToAccount(parsedPath.claimKey).address;
        } catch {
          return {
            ok: false,
            response: buildErrorOrChallengeResponse(400, challenge, 'invalid_slip'),
          };
        }
        if (derivedClaimAddr.toLowerCase() !== onChainSlips[0]!.claimSigner.toLowerCase()) {
          return {
            ok: false,
            response: buildErrorOrChallengeResponse(402, challenge, 'invalid_claim_key'),
          };
        }
      }

      // Helper for C4.5 / C4.6 / C4.7 shared between fresh settlement and C4.8 resume!
      const finalizeConfirmedReceipt = async (params: {
        txHash: Hex;
        txReceipt: PaymentReceiptTxReceiptLike;
        heldSlipLeases: AcquiredStoreLease[];
        existingResumeToken?: string;
        existingResumeTokenHash?: Hex;
      }): Promise<TollboothVerificationResult> => {
        const { txHash, txReceipt, heldSlipLeases } = params;
        const isResumeMode = heldSlipLeases.length === 0;

        const commitPendingAndRespond = async (
          retryAfterSec: number,
          causeErr?: unknown,
          wasStoreThrow = false,
        ): Promise<TollboothVerificationResult> => {
          if (causeErr) {
            reportError(causeErr, wasStoreThrow ? 'replay_store_unavailable' : 'settlement_pending');
          }
          if (isResumeMode) {
            if (wasStoreThrow) {
              return {
                ok: false,
                response: buildErrorOrChallengeResponse(503, challenge, 'replay_store_unavailable'),
              };
            }
            return {
              ok: false,
              response: buildErrorOrChallengeResponse(
                402,
                challenge,
                'settlement_pending',
                {
                  txHash,
                  ...(params.existingResumeToken ? { resumeToken: params.existingResumeToken } : {}),
                },
                { 'Retry-After': String(retryAfterSec) },
              ),
            };
          }

          const resumeToken = params.existingResumeToken ?? randomHex32();
          const resumeTokenHash = params.existingResumeTokenHash ?? hashResumeToken(resumeToken);
          const pendingRec: PaymentReplayRecord = {
            status: 'pending',
            path: pathTag,
            txHash,
            ...(orderId ? { orderId } : {}),
            resumeTokenHash,
            at: Math.floor(nowSec()),
          };
          let pendingCommitted = false;
          try {
            for (const leaseItem of heldSlipLeases) {
              const ok = await replayStore.commit(leaseItem.key, leaseItem.lease, pendingRec, {
                ttlSec: 900,
              });
              if (ok) pendingCommitted = true;
            }
          } catch (storeErr) {
            reportError(storeErr, 'replay_store_unavailable');
            await releaseAllLeases(replayStore, heldSlipLeases, reportStoreError);
            return {
              ok: false,
              response: buildErrorOrChallengeResponse(503, challenge, 'replay_store_unavailable'),
            };
          }
          if (!pendingCommitted) {
            reportError(
              new Error('Pending settlement record was not committed because slip lease expired'),
              'replay_store_pending_commit_lost',
            );
          }
          return {
            ok: false,
            response: buildErrorOrChallengeResponse(
              402,
              challenge,
              'settlement_pending',
              pendingCommitted ? { txHash, resumeToken } : { txHash },
              { 'Retry-After': String(retryAfterSec) },
            ),
          };
        };

        // 1. Check receipt status
        const okStatus =
          txReceipt.status === 'success' || txReceipt.status === 1 || txReceipt.status === '0x1';
        if (!okStatus) {
          if (!isResumeMode) {
            await releaseAllLeases(replayStore, heldSlipLeases, reportStoreError);
          }
          return {
            ok: false,
            response: buildErrorOrChallengeResponse(402, challenge, 'settlement_failed'),
          };
        }

        // 2. Match expected vault event in tx logs
        const candidates = findPaymentsInTransaction({
          receipt: txReceipt,
          tx: null,
          txHash,
          vault: slipVaultTag,
          settlementTypes: [expectedSettlementType],
          asset,
          recipient: merchantAddress,
          slipId: BigInt(slipIdsStr[0]!),
        }).filter((m) => {
          if (expectedSettlementType === 'combine_pay') {
            return (
              m.slipIds.length === slipIdsStr.length &&
              m.slipIds.every((id, i) => id === slipIdsStr[i])
            );
          }
          return m.slipIds[0] === slipIdsStr[0];
        });

        let verifiedMatch: (PaymentMatch & { grossAmount: bigint; feeAmount: bigint }) | null = null;
        for (const cand of candidates) {
          const checked = await verifyPaymentMatchOnChain({
            publicClient: pc,
            receipt: txReceipt,
            match: cand,
            asset,
            recipient: merchantAddress,
          });
          if (checked.ok) {
            verifiedMatch = checked.match;
            break;
          }
        }

        if (!verifiedMatch) {
          if (!isResumeMode) {
            await releaseAllLeases(replayStore, heldSlipLeases, reportStoreError);
          }
          return {
            ok: false,
            response: buildErrorOrChallengeResponse(402, challenge, 'settlement_failed'),
          };
        }

        const effectiveMinNet = requiredNetForSettlementType(verifiedMatch.settlementType, thresholds);
        if (verifiedMatch.netAmount < effectiveMinNet) {
          if (!isResumeMode) {
            await releaseAllLeases(replayStore, heldSlipLeases, reportStoreError);
          }
          return {
            ok: false,
            response: buildErrorOrChallengeResponse(402, challenge, 'insufficient_net_amount'),
          };
        }

        // 3. Read confirmed block header (Note #5: failure routes to C4.7!)
        const blockNum = Number(txReceipt.blockNumber);
        let blockTs: number;
        try {
          if (!Number.isSafeInteger(blockNum) || blockNum < 0) {
            throw new Error('Invalid receipt block number');
          }
          const blockObj = await pc.getBlock!({ blockNumber: BigInt(blockNum) });
          blockTs = Number(blockObj?.timestamp);
          if (!Number.isSafeInteger(blockTs) || blockTs <= 0) {
            throw new Error('Invalid block timestamp');
          }
        } catch (err) {
          return commitPendingAndRespond(5, err, false);
        }

        // 4. Acquire `'serve:' + paymentKey` (brief retry on in_flight)
        const serveKey = `serve:${verifiedMatch.paymentKey}`;
        let serveAcq: Awaited<ReturnType<PaymentReplayStore['tryAcquire']>>;
        try {
          serveAcq = await replayStore.tryAcquire(serveKey, { leaseSec: 60 });
          for (let attempt = 0; attempt < 3 && serveAcq.state === 'in_flight'; attempt++) {
            await delayMs(50);
            serveAcq = await replayStore.tryAcquire(serveKey, { leaseSec: 60 });
          }
        } catch (err) {
          return commitPendingAndRespond(5, err, true);
        }

        const serveTtlSec = Math.max(86_400, maxProofAgeSec + 600);

        if (serveAcq.state === 'settled') {
          if (!isResumeMode) {
            for (const leaseItem of heldSlipLeases) {
              try {
                await replayStore.commit(leaseItem.key, leaseItem.lease, serveAcq.record, {
                  ttlSec: serveTtlSec,
                });
              } catch (err) {
                reportError(err, 'replay_store_secondary_commit_failed');
              }
            }
          }
          const callerAuthorized =
            (pathTag === 'A' && serveAcq.record.path === 'A') ||
            resumeTokenMatches(parsedPath.resumeHeader, serveAcq.record.resumeTokenHash);
          return {
            ok: false,
            response: buildAlreadyUsedResponse(challenge!, serveAcq.record.receipt, callerAuthorized),
          };
        }

        if (serveAcq.state === 'in_flight') {
          return commitPendingAndRespond(5);
        }

        // 5. Sign verified receipt & commit `'serve:'` as single linearization point
        const serveLease = serveAcq.lease;
        let receipt: PaymentReceiptBundleV1;
        try {
          const issued = await issueReceiptFromVerifiedMatch({
            createBundle: createSignedPaymentReceipt,
            match: verifiedMatch,
            txHash,
            blockNumber: blockNum,
            blockTimestamp: blockTs,
            asset,
            recipient: merchantAddress,
            merchantLabel: config.merchantLabel,
            orderId,
            signer: config.receiptSigner,
          });
          receipt = issued.bundle;
        } catch (err) {
          try {
            await replayStore.release(serveKey, serveLease);
          } catch (relErr) {
            reportError(relErr, 'replay_store_release_failed');
          }
          return commitPendingAndRespond(5, err, false);
        }

        let serveRecord: PaymentReplayRecord;
        let serveCommitted = false;
        try {
          serveRecord = {
            status: 'served',
            path: pathTag,
            paymentKey: verifiedMatch.paymentKey,
            txHash,
            receipt,
            ...(orderId ? { orderId } : {}),
            ...(params.existingResumeTokenHash
              ? { resumeTokenHash: params.existingResumeTokenHash }
              : {}),
            at: Math.floor(nowSec()),
          };
          serveCommitted = await replayStore.commit(serveKey, serveLease, serveRecord, {
            ttlSec: serveTtlSec,
          });
        } catch (err) {
          try {
            await replayStore.release(serveKey, serveLease);
          } catch (relErr) {
            reportError(relErr, 'replay_store_release_failed');
          }
          return commitPendingAndRespond(5, err, true);
        }

        if (!serveCommitted) {
          // Note #1: delegate directly to Step 7 (`402 settlement_pending` or `503`)
          return commitPendingAndRespond(5);
        }

        // `'serve:'` committed true! Best-effort commit held `slip:` leases (skipped in C4.8)
        if (!isResumeMode) {
          for (const leaseItem of heldSlipLeases) {
            try {
              await replayStore.commit(leaseItem.key, leaseItem.lease, serveRecord, {
                ttlSec: serveTtlSec,
              });
            } catch (err) {
              reportError(err, 'replay_store_secondary_commit_failed');
            }
          }
        }

        return {
          ok: true,
          context: {
            receipt,
            paymentKey: verifiedMatch.paymentKey,
            confirmed: true,
            slipId: slipIdsStr[0]!,
            txHash,
            asset,
            vault: slipVaultTag,
            grossAmount: verifiedMatch.grossAmount,
            feeAmount: verifiedMatch.feeAmount,
            netAmount: verifiedMatch.netAmount,
            minNetAmountRequired: effectiveMinNet,
            overpaidNetAmount:
              verifiedMatch.netAmount > effectiveMinNet
                ? verifiedMatch.netAmount - effectiveMinNet
                : 0n,
            ...(orderId ? { orderId } : {}),
          },
        };
      };

      // C4.2: Store lookup & acquisition BEFORE the ACTIVE check
      const slipLeaseSec = Math.ceil(settlementTimeoutMs / 1000) + 60;
      let slipAcquire;
      try {
        slipAcquire = await acquireAll(replayStore, slipStoreKeys, slipLeaseSec, reportStoreError);
      } catch (err) {
        reportError(err, 'replay_store_unavailable');
        return {
          ok: false,
          response: buildErrorOrChallengeResponse(503, challenge, 'replay_store_unavailable'),
        };
      }

      if (slipAcquire.state === 'in_flight') {
        return {
          ok: false,
          response: buildErrorOrChallengeResponse(replayStatusCode, challenge, 'slip_in_flight'),
        };
      }

      if (slipAcquire.state === 'settled') {
        const rec = slipAcquire.record;
        const callerAuthorized =
          (pathTag === 'A' && rec.path === 'A') ||
          resumeTokenMatches(parsedPath.resumeHeader, rec.resumeTokenHash);

        if (rec.status === 'served') {
          return {
            ok: false,
            response: buildAlreadyUsedResponse(challenge, rec.receipt, callerAuthorized),
          };
        }

        // Pending record -> C4.8 authenticated retry (holds ZERO slip leases!)
        if (!callerAuthorized || rec.orderId !== orderId) {
          return {
            ok: false,
            response: buildAlreadyUsedResponse(challenge, undefined, false),
          };
        }

        if (rec.txHash) {
          let txReceipt: PaymentReceiptTxReceiptLike | null = null;
          try {
            txReceipt = await pc.getTransactionReceipt({ hash: rec.txHash });
          } catch {
            txReceipt = null;
          }
          if (!txReceipt) {
            return {
              ok: false,
              response: buildErrorOrChallengeResponse(
                402,
                challenge,
                'settlement_pending',
                {
                  txHash: rec.txHash,
                  ...(parsedPath.resumeHeader ? { resumeToken: parsedPath.resumeHeader } : {}),
                },
                { 'Retry-After': '15' },
              ),
            };
          }
          if (minConfirmations > 0) {
            let headBlock: number | null = null;
            try {
              headBlock = Number(await pc.getBlockNumber!());
            } catch {
              headBlock = null;
            }
            const rBlock = Number(txReceipt.blockNumber);
            if (headBlock === null || headBlock < rBlock || headBlock - rBlock < minConfirmations) {
              return {
                ok: false,
                response: buildErrorOrChallengeResponse(
                  402,
                  challenge,
                  'settlement_pending',
                  {
                    txHash: rec.txHash,
                    ...(parsedPath.resumeHeader ? { resumeToken: parsedPath.resumeHeader } : {}),
                  },
                  { 'Retry-After': '15' },
                ),
              };
            }
          }
          return finalizeConfirmedReceipt({
            txHash: rec.txHash,
            txReceipt,
            heldSlipLeases: [],
            existingResumeToken: parsedPath.resumeHeader,
            existingResumeTokenHash: rec.resumeTokenHash,
          });
        }

        // Pending record without txHash
        const allStillActive = onChainSlips.every((s) => s.status === SlipStatus.ACTIVE);
        return {
          ok: false,
          response: buildErrorOrChallengeResponse(
            402,
            challenge,
            allStillActive ? 'settlement_pending' : 'settlement_unknown',
            parsedPath.resumeHeader ? { resumeToken: parsedPath.resumeHeader } : undefined,
          ),
        };
      }

      // ---- Fresh acquisition (`heldSlipLeases` held; MUST release on any pre-settlement error!) ----
      const heldSlipLeases = slipAcquire.leases;
      let leasesTransferred = false;
      try {
        let totalSlipBacking = 0n;
        let lockedCreatorLower: string | null = null;
        for (let idx = 0; idx < onChainSlips.length; idx++) {
          const s = onChainSlips[idx]!;
          if (s.status !== SlipStatus.ACTIVE) {
            return {
              ok: false,
              response: buildErrorOrChallengeResponse(402, challenge, 'slip_not_active'),
            };
          }
          if (s.asset.toLowerCase() !== expectedTokenAddress) {
            return {
              ok: false,
              response: buildErrorOrChallengeResponse(402, challenge, 'asset_mismatch'),
            };
          }
          const needsNoTakeBackCheck =
            requireNoTakeBack &&
            (parsedPath.kind === 'A' || parsedPath.permit.kind === 'cash');
          if (needsNoTakeBackCheck) {
            if (s.cancelLockedUntil !== NO_TAKE_BACK_LOCK || s.nonce !== 0n) {
              return {
                ok: false,
                response: buildErrorOrChallengeResponse(402, challenge, 'no_take_back_required'),
              };
            }
          }
          if (
            parsedPath.kind === 'B' &&
            parsedPath.permit.kind === 'combine' &&
            s.cancelLockedUntil === NO_TAKE_BACK_LOCK
          ) {
            const cLower = s.creator.toLowerCase();
            if (lockedCreatorLower === null) {
              lockedCreatorLower = cLower;
            } else if (lockedCreatorLower !== cLower) {
              return {
                ok: false,
                response: buildErrorOrChallengeResponse(402, challenge, 'mixed_locked_creators'),
              };
            }
          }
          totalSlipBacking += s.amount;
        }

        // Fetch head block timestamp for deadline checks / Path A signing
        let headSec: bigint;
        try {
          const latestBlock = await pc.getBlock();
          headSec = BigInt(latestBlock.timestamp);
        } catch {
          headSec = BigInt(Math.floor(nowSec()));
        }

        let settleMode: 'cash' | 'split' | 'combine';
        let paymentGross: bigint;
        let relayBody: Record<string, unknown>;

        if (parsedPath.kind === 'A') {
          settleMode = 'cash';
          paymentGross = totalSlipBacking;
          if (paymentGross < thresholds.grossRequired) {
            return {
              ok: false,
              response: buildErrorOrChallengeResponse(402, challenge, 'insufficient_slip_amount'),
            };
          }
          const expectedNet = deductProtocolFeeCeiling(paymentGross);
          if (expectedNet < thresholds.requiredVaultNet) {
            return {
              ok: false,
              response: buildErrorOrChallengeResponse(402, challenge, 'insufficient_net_amount'),
            };
          }
          const deadline = computePermitDeadline(headSec, 900n);
          const signedCash = await signCashPermit(parsedPath.claimKey, {
            slipId: BigInt(parsedPath.slipId),
            recipient: merchantAddress,
            nonce: onChainSlips[0]!.nonce,
            deadline,
            relayer: ZERO_ADDRESS,
            vault: slipVaultTag,
          });
          relayBody = {
            vault: slipVaultAddr,
            slipId: parsedPath.slipId,
            recipient: merchantAddress,
            relayer: ZERO_ADDRESS,
            deadline: deadline.toString(10),
            signature: signedCash.signature,
          };
        } else {
          const permit = parsedPath.permit;
          const deadlineBig = BigInt(permit.deadline);
          if (deadlineBig <= headSec) {
            return {
              ok: false,
              response: buildErrorOrChallengeResponse(402, challenge, 'invalid_permit_signature'),
            };
          }
          const relayerAddr = permit.relayer ? getAddress(permit.relayer) : ZERO_ADDRESS;

          if (!permit.kind || permit.kind === 'cash') {
            settleMode = 'cash';
            const targetRecipient = permit.recipient ? getAddress(permit.recipient) : merchantAddress;
            if (targetRecipient.toLowerCase() !== merchantAddress.toLowerCase()) {
              return {
                ok: false,
                response: buildErrorOrChallengeResponse(402, challenge, 'recipient_mismatch'),
              };
            }
            paymentGross = totalSlipBacking;
            if (paymentGross < thresholds.grossRequired) {
              return {
                ok: false,
                response: buildErrorOrChallengeResponse(402, challenge, 'insufficient_slip_amount'),
              };
            }
            const td = buildCashPermitTypedData({
              slipId: BigInt(slipIdsStr[0]!),
              recipient: merchantAddress,
              nonce: onChainSlips[0]!.nonce,
              deadline: deadlineBig,
              relayer: relayerAddr,
              vault: slipVaultTag,
            });
            const sigOk = await verifyPermitSignatureForActiveSlip({
              publicClient: pc,
              expectedSigner: onChainSlips[0]!.claimSigner,
              domain: td.domain as unknown as Record<string, unknown>,
              types: td.types,
              primaryType: td.primaryType,
              message: td.message as unknown as Record<string, unknown>,
              signature: permit.signature,
              allowPacked130: true,
            });
            if (!sigOk) {
              return {
                ok: false,
                response: buildErrorOrChallengeResponse(402, challenge, 'invalid_permit_signature'),
              };
            }
            relayBody = {
              vault: slipVaultAddr,
              slipId: slipIdsStr[0]!,
              recipient: merchantAddress,
              relayer: relayerAddr,
              deadline: deadlineBig.toString(10),
              signature: permit.signature,
              ...(permit.referralConsentSignature
                ? { referralConsentSignature: permit.referralConsentSignature }
                : {}),
            };
          } else if (permit.kind === 'split') {
            settleMode = 'split';
            if (getAddress(permit.merchant).toLowerCase() !== merchantAddress.toLowerCase()) {
              return {
                ok: false,
                response: buildErrorOrChallengeResponse(402, challenge, 'recipient_mismatch'),
              };
            }
            paymentGross = BigInt(permit.paymentAmount);
            const remainder = totalSlipBacking - paymentGross;
            const minChange = minSlipAmount(asset, slipVaultTag);
            if (remainder < 0n || (remainder > 0n && remainder < minChange)) {
              return {
                ok: false,
                response: buildErrorOrChallengeResponse(402, challenge, 'dust_cliff'),
              };
            }
            const changeReceiverAddr = getAddress(permit.changeReceiver);
            const newChangeSignerAddr = getAddress(permit.newChangeSigner);
            const changeIsZero = changeReceiverAddr.toLowerCase() === ZERO_ADDRESS;
            const signerIsZero = newChangeSignerAddr.toLowerCase() === ZERO_ADDRESS;
            if (remainder === 0n ? !changeIsZero || !signerIsZero : changeIsZero || signerIsZero) {
              return {
                ok: false,
                response: buildErrorOrChallengeResponse(402, challenge, 'invalid_change_signer'),
              };
            }
            if (paymentGross < thresholds.grossRequired || paymentGross > totalSlipBacking) {
              return {
                ok: false,
                response: buildErrorOrChallengeResponse(402, challenge, 'insufficient_slip_amount'),
              };
            }
            const td = buildSplitPermitTypedData({
              slipId: BigInt(slipIdsStr[0]!),
              paymentAmount: paymentGross,
              merchant: merchantAddress,
              changeReceiver: changeReceiverAddr,
              newChangeSigner: newChangeSignerAddr,
              nonce: onChainSlips[0]!.nonce,
              deadline: deadlineBig,
              relayer: relayerAddr,
              vault: slipVaultTag,
            });
            const sigOk = await verifyPermitSignatureForActiveSlip({
              publicClient: pc,
              expectedSigner: onChainSlips[0]!.claimSigner,
              domain: td.domain as unknown as Record<string, unknown>,
              types: td.types,
              primaryType: td.primaryType,
              message: td.message as unknown as Record<string, unknown>,
              signature: permit.signature,
            });
            if (!sigOk) {
              return {
                ok: false,
                response: buildErrorOrChallengeResponse(402, challenge, 'invalid_permit_signature'),
              };
            }
            relayBody = {
              vault: slipVaultAddr,
              slipId: slipIdsStr[0]!,
              paymentAmount: paymentGross.toString(10),
              merchant: merchantAddress,
              changeReceiver: changeReceiverAddr,
              newChangeSigner: newChangeSignerAddr,
              relayer: relayerAddr,
              deadline: deadlineBig.toString(10),
              signature: permit.signature,
            };
          } else if (permit.kind === 'combine') {
            settleMode = 'combine';
            if (getAddress(permit.merchant).toLowerCase() !== merchantAddress.toLowerCase()) {
              return {
                ok: false,
                response: buildErrorOrChallengeResponse(402, challenge, 'recipient_mismatch'),
              };
            }
            paymentGross = BigInt(permit.paymentAmount);
            const remainder = totalSlipBacking - paymentGross;
            const minChange = minSlipAmount(asset, slipVaultTag);
            if (remainder < 0n || (remainder > 0n && remainder < minChange)) {
              return {
                ok: false,
                response: buildErrorOrChallengeResponse(402, challenge, 'dust_cliff'),
              };
            }
            const changeReceiverAddr = getAddress(permit.changeReceiver);
            const newChangeSignerAddr = getAddress(permit.newChangeSigner);
            const changeIsZero = changeReceiverAddr.toLowerCase() === ZERO_ADDRESS;
            const signerIsZero = newChangeSignerAddr.toLowerCase() === ZERO_ADDRESS;
            if (remainder === 0n ? !changeIsZero || !signerIsZero : changeIsZero || signerIsZero) {
              return {
                ok: false,
                response: buildErrorOrChallengeResponse(402, challenge, 'invalid_change_signer'),
              };
            }
            if (paymentGross < thresholds.grossRequired || paymentGross > totalSlipBacking) {
              return {
                ok: false,
                response: buildErrorOrChallengeResponse(402, challenge, 'insufficient_slip_amount'),
              };
            }
            const slipIdsBig = slipIdsStr.map((id) => BigInt(id));
            for (let i = 0; i < slipIdsBig.length; i++) {
              const td = buildRearrangePermitTypedData({
                slipId: slipIdsBig[i]!,
                slipIds: slipIdsBig,
                paymentAmount: paymentGross,
                merchant: merchantAddress,
                changeReceiver: changeReceiverAddr,
                newChangeSigner: newChangeSignerAddr,
                nonce: onChainSlips[i]!.nonce,
                deadline: deadlineBig,
                relayer: relayerAddr,
                vault: slipVaultTag,
              });
              const sigOk = await verifyPermitSignatureForActiveSlip({
                publicClient: pc,
                expectedSigner: onChainSlips[i]!.claimSigner,
                domain: td.domain as unknown as Record<string, unknown>,
                types: td.types,
                primaryType: td.primaryType,
                message: td.message as unknown as Record<string, unknown>,
                signature: permit.signatures[i]!,
              });
              if (!sigOk) {
                return {
                  ok: false,
                  response: buildErrorOrChallengeResponse(402, challenge, 'invalid_permit_signature'),
                };
              }
            }
            relayBody = {
              vault: slipVaultAddr,
              slipIds: slipIdsStr,
              signatures: permit.signatures,
              paymentAmount: paymentGross.toString(10),
              merchant: merchantAddress,
              changeReceiver: changeReceiverAddr,
              newChangeSigner: newChangeSignerAddr,
              relayer: relayerAddr,
              deadline: deadlineBig.toString(10),
            };
          } else {
            throw new TollboothInputError('invalid_permit');
          }
        }

        // C4.3: Call settler — ONLY txHash is read from its answer!
        const expectedNet = deductProtocolFeeCeiling(paymentGross);
        let settledTxHash: Hex;
        try {
          const settled = await settler({
            mode: settleMode,
            vault: slipVaultTag,
            vaultAddress: slipVaultAddr,
            merchantAddress,
            asset,
            grossAmount: paymentGross,
            expectedNetAmount: expectedNet,
            relayBody,
          });
          const rawHash = String(settled?.txHash ?? '').trim();
          if (!/^0x[0-9a-fA-F]{64}$/.test(rawHash)) {
            throw new RelaySettlementError('Settler did not return a valid transaction hash', {
              definitePreBroadcast: false,
            });
          }
          settledTxHash = rawHash.toLowerCase() as Hex;
        } catch (err) {
          if (err instanceof RelaySettlementError && err.definitePreBroadcast === true) {
            return {
              ok: false,
              response: buildErrorOrChallengeResponse(402, challenge, 'settlement_failed'),
            };
          }
          reportError(err, 'settlement_unknown');
          const resumeToken = randomHex32();
          const resumeTokenHash = hashResumeToken(resumeToken);
          const pendingTtl = Math.min(900, Math.ceil(settlementTimeoutMs / 1000) + 60);
          const pendingRec: PaymentReplayRecord = {
            status: 'pending',
            path: pathTag,
            ...(orderId ? { orderId } : {}),
            resumeTokenHash,
            at: Math.floor(nowSec()),
          };
          let pendingCommitted = false;
          leasesTransferred = true;
          try {
            for (const leaseItem of heldSlipLeases) {
              const ok = await replayStore.commit(leaseItem.key, leaseItem.lease, pendingRec, {
                ttlSec: pendingTtl,
              });
              if (ok) pendingCommitted = true;
            }
          } catch (storeErr) {
            reportError(storeErr, 'replay_store_unavailable');
            await releaseAllLeases(replayStore, heldSlipLeases, reportStoreError);
            return {
              ok: false,
              response: buildErrorOrChallengeResponse(503, challenge, 'replay_store_unavailable'),
            };
          }
          if (!pendingCommitted) {
            reportError(
              new Error('Pending settlement record was not committed because slip lease expired'),
              'replay_store_pending_commit_lost',
            );
          }
          return {
            ok: false,
            response: buildErrorOrChallengeResponse(
              402,
              challenge,
              'settlement_unknown',
              pendingCommitted ? { resumeToken } : undefined,
            ),
          };
        }

        // C4.4: Poll for confirmed receipt + confirmation depth
        const deadlineMs = Date.now() + settlementTimeoutMs;
        let confirmedReceipt: PaymentReceiptTxReceiptLike | null = null;
        while (true) {
          try {
            const candidateReceipt = await pc.getTransactionReceipt({ hash: settledTxHash });
            if (candidateReceipt) {
              if (minConfirmations > 0) {
                const headBlock = Number(await pc.getBlockNumber!());
                const rBlock = Number(candidateReceipt.blockNumber);
                if (
                  Number.isSafeInteger(headBlock) &&
                  headBlock >= rBlock &&
                  headBlock - rBlock >= minConfirmations
                ) {
                  confirmedReceipt = candidateReceipt;
                  break;
                }
              } else {
                confirmedReceipt = candidateReceipt;
                break;
              }
            }
          } catch {
            // Keep polling on not-found / transient RPC errors
          }

          const remaining = deadlineMs - Date.now();
          if (remaining <= 0) break;
          await delayMs(Math.min(settlementPollMs, remaining));
        }

        leasesTransferred = true;
        if (!confirmedReceipt) {
          // C4.6: Timeout while pending -> commit short 900s pending record with CSPRNG resumeToken
          const resumeToken = randomHex32();
          const resumeTokenHash = hashResumeToken(resumeToken);
          const pendingRec: PaymentReplayRecord = {
            status: 'pending',
            path: pathTag,
            txHash: settledTxHash,
            ...(orderId ? { orderId } : {}),
            resumeTokenHash,
            at: Math.floor(nowSec()),
          };
          let pendingCommitted = false;
          try {
            for (const leaseItem of heldSlipLeases) {
              const ok = await replayStore.commit(leaseItem.key, leaseItem.lease, pendingRec, {
                ttlSec: 900,
              });
              if (ok) pendingCommitted = true;
            }
          } catch (storeErr) {
            reportError(storeErr, 'replay_store_unavailable');
            await releaseAllLeases(replayStore, heldSlipLeases, reportStoreError);
            return {
              ok: false,
              response: buildErrorOrChallengeResponse(503, challenge, 'replay_store_unavailable'),
            };
          }
          if (!pendingCommitted) {
            reportError(
              new Error('Pending settlement record was not committed because slip lease expired'),
              'replay_store_pending_commit_lost',
            );
          }
          return {
            ok: false,
            response: buildErrorOrChallengeResponse(
              402,
              challenge,
              'settlement_pending',
              pendingCommitted ? { txHash: settledTxHash, resumeToken } : { txHash: settledTxHash },
              { 'Retry-After': '30' },
            ),
          };
        }

        return finalizeConfirmedReceipt({
          txHash: settledTxHash,
          txReceipt: confirmedReceipt,
          heldSlipLeases,
        });
      } finally {
        if (!leasesTransferred) {
          await releaseAllLeases(replayStore, heldSlipLeases, reportStoreError);
        }
      }
    } catch (err) {
      if (err instanceof TollboothInputError) {
        return {
          ok: false,
          response: buildErrorOrChallengeResponse(err.status, challenge, err.code),
        };
      }
      if (err instanceof ReplayStoreFullError) {
        reportError(err, 'replay_store_unavailable');
        return {
          ok: false,
          response: buildErrorOrChallengeResponse(503, challenge, 'replay_store_unavailable'),
        };
      }
      reportError(err, 'internal_error');
      return {
        ok: false,
        response: buildErrorOrChallengeResponse(500, undefined, 'internal_error'),
      };
    }
  }

  function wrapFetch(
    handler: (
      request: Request,
      context: CryptoSlipSettlementContext,
    ) => Response | Promise<Response>,
  ): (request: Request) => Promise<Response> {
    return async (request: Request): Promise<Response> => {
      try {
        const result = await verifyRequest(request);
        if (!result.ok) return result.response;

        const receiptHeaderVal = encodeReceiptHeaderValue(result.context.receipt);
        let downstream: Response;
        try {
          downstream = await handler(request, result.context);
        } catch (err) {
          reportError(err, 'internal_error');
          const errHeaders = new Headers({
            'Content-Type': 'application/json; charset=utf-8',
            [X_PAYMENT_RECEIPT_HEADER]: receiptHeaderVal,
          });
          applyPaidPrivacyHeaders(errHeaders);
          return new Response(
            JSON.stringify({
              ok: false,
              code: 'internal_error',
              error: fixedErrorMessage('internal_error'),
            }),
            { status: 500, headers: errHeaders },
          );
        }

        const headers = new Headers(downstream.headers);
        if (!headers.has(X_PAYMENT_RECEIPT_HEADER)) {
          headers.set(X_PAYMENT_RECEIPT_HEADER, receiptHeaderVal);
        }
        applyPaidPrivacyHeaders(headers);
        return new Response(downstream.body, {
          status: downstream.status,
          statusText: downstream.statusText,
          headers,
        });
      } catch (err) {
        if (err instanceof TollboothInputError) {
          return buildErrorOrChallengeResponse(err.status, undefined, err.code);
        }
        reportError(err, 'internal_error');
        return buildErrorOrChallengeResponse(500, undefined, 'internal_error');
      }
    };
  }

  return {
    config,
    replayStore,
    computeChallenge,
    verifyRequest,
    wrapFetch,
  };
}

// ============================================================================
// Universal Hono / Express / Fetch Adapter (`withCryptoSlip`, `D1–D3`)
// ============================================================================

export interface HonoContextLike {
  req: { raw: Request };
  res?: Response;
  set?: (key: string, value: unknown) => void;
}

export interface NodeIncomingMessageLike {
  method?: string;
  url?: string;
  originalUrl?: string;
  headers?: Record<string, string | string[] | undefined>;
  cryptoSlip?: CryptoSlipSettlementContext;
  cryptoSlipReceipt?: PaymentReceiptBundleV1;
}

export interface NodeServerResponseLike {
  statusCode?: number;
  getHeader?: (name: string) => string | number | string[] | undefined;
  setHeader(name: string, value: string | number | readonly string[]): unknown;
  status?: (code: number) => NodeServerResponseLike;
  json?: (body: unknown) => unknown;
  end?: (chunk?: string) => unknown;
}

function nodeReqToWebRequest(req: NodeIncomingMessageLike): Request {
  const method = String(req?.method || 'GET').trim().toUpperCase();
  if (!ALLOWED_NODE_HTTP_METHODS.has(method)) {
    throw new TollboothInputError('method_not_allowed', undefined, 405);
  }

  const rawPath = req?.originalUrl ?? req?.url ?? '/';
  if (typeof rawPath !== 'string' || rawPath.length === 0 || rawPath.length > 8_192) {
    throw new TollboothInputError('invalid_request', undefined, 400);
  }
  if (!rawPath.startsWith('/') || rawPath.startsWith('//') || rawPath.includes('\\')) {
    throw new TollboothInputError('invalid_request', undefined, 400);
  }
  for (let i = 0; i < rawPath.length; i++) {
    const c = rawPath.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) {
      throw new TollboothInputError('invalid_request', undefined, 400);
    }
  }

  try {
    const headers = new Headers();
    for (const [k, v] of Object.entries(req?.headers ?? {})) {
      if (Array.isArray(v)) {
        for (const item of v) {
          if (typeof item === 'string') headers.append(k, item);
        }
      } else if (typeof v === 'string') {
        headers.append(k, v);
      }
    }
    const url = new URL(rawPath, 'http://tollbooth.invalid');
    return new Request(url.toString(), { method, headers });
  } catch {
    throw new TollboothInputError('invalid_request', undefined, 400);
  }
}

function writeResponseToNodeRes(
  nodeRes: NodeServerResponseLike,
  status: number,
  headers: Record<string, string> | Headers,
  bodyObj: unknown,
): void {
  if (headers instanceof Headers) {
    headers.forEach((value, key) => {
      nodeRes.setHeader(key, value);
    });
  } else {
    for (const [key, value] of Object.entries(headers)) {
      nodeRes.setHeader(key, value);
    }
  }
  if (typeof nodeRes.status === 'function' && typeof nodeRes.json === 'function') {
    const statusRes = nodeRes.status(status);
    statusRes.json?.(bodyObj);
  } else {
    nodeRes.statusCode = status;
    nodeRes.end?.(JSON.stringify(bodyObj));
  }
}

export function withCryptoSlip(
  config: CryptoSlipTollboothConfig,
  fetchHandler: (
    request: Request,
    context: CryptoSlipSettlementContext,
  ) => Response | Promise<Response>,
): (request: Request) => Promise<Response>;
export function withCryptoSlip(
  config: CryptoSlipTollboothConfig,
): (
  arg1: Request | HonoContextLike | NodeIncomingMessageLike,
  arg2?: (() => Promise<void>) | NodeServerResponseLike,
  arg3?: (err?: unknown) => void,
) => Promise<Response | void>;
export function withCryptoSlip(
  config: CryptoSlipTollboothConfig,
  fetchHandler?: (
    request: Request,
    context: CryptoSlipSettlementContext,
  ) => Response | Promise<Response>,
) {
  const tollbooth = createCryptoSlipTollbooth(config);

  const reportError = (err: unknown, code: string) => {
    try {
      config.onError?.(err, { code });
    } catch {
      // Ignore error-handler throw
    }
  };

  if (fetchHandler) {
    return tollbooth.wrapFetch(fetchHandler);
  }

  return async (
    arg1: Request | HonoContextLike | NodeIncomingMessageLike,
    arg2?: (() => Promise<void>) | NodeServerResponseLike,
    arg3?: (err?: unknown) => void,
  ): Promise<Response | void> => {
    // 1. Direct Fetch `Request` invocation
    if (arg1 instanceof Request) {
      try {
        const verified = await tollbooth.verifyRequest(arg1);
        if (!verified.ok) return verified.response;
        const headers = new Headers({
          'Content-Type': 'application/json; charset=utf-8',
          [X_PAYMENT_RECEIPT_HEADER]: encodeReceiptHeaderValue(verified.context.receipt),
        });
        applyPaidPrivacyHeaders(headers);
        return new Response(JSON.stringify({ ok: true, receipt: verified.context.receipt }), {
          status: 200,
          headers,
        });
      } catch (err) {
        if (err instanceof TollboothInputError) {
          return new Response(
            JSON.stringify({ ok: false, code: err.code, error: fixedErrorMessage(err.code) }),
            {
              status: err.status,
              headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
            },
          );
        }
        reportError(err, 'internal_error');
        return new Response(
          JSON.stringify({
            ok: false,
            code: 'internal_error',
            error: fixedErrorMessage('internal_error'),
          }),
          {
            status: 500,
            headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
          },
        );
      }
    }

    // 2. Hono middleware `(c, next)`
    if (
      typeof arg1 === 'object' &&
      arg1 !== null &&
      'req' in arg1 &&
      (arg1 as HonoContextLike).req?.raw instanceof Request &&
      typeof arg2 === 'function'
    ) {
      const c = arg1 as HonoContextLike;
      const next = arg2 as () => Promise<void>;
      const verified = await tollbooth.verifyRequest(c.req.raw);
      if (!verified.ok) return verified.response;

      const receiptHeaderVal = encodeReceiptHeaderValue(verified.context.receipt);
      c.set?.('cryptoSlip', verified.context);
      c.set?.('cryptoSlipReceipt', verified.context.receipt);
      try {
        await next();
      } catch (err) {
        // D1: Preserve X-Payment-Receipt and D3 headers even when downstream throws post-payment!
        reportError(err, 'internal_error');
        const errHeaders = new Headers({
          'Content-Type': 'application/json; charset=utf-8',
          [X_PAYMENT_RECEIPT_HEADER]: receiptHeaderVal,
        });
        applyPaidPrivacyHeaders(errHeaders);
        c.res = new Response(
          JSON.stringify({
            ok: false,
            code: 'internal_error',
            error: fixedErrorMessage('internal_error'),
          }),
          { status: 500, headers: errHeaders },
        );
        return;
      }
      if (c.res) {
        const headers = new Headers(c.res.headers);
        if (!headers.has(X_PAYMENT_RECEIPT_HEADER)) {
          headers.set(X_PAYMENT_RECEIPT_HEADER, receiptHeaderVal);
        }
        applyPaidPrivacyHeaders(headers);
        c.res = new Response(c.res.body, {
          status: c.res.status,
          statusText: c.res.statusText,
          headers,
        });
      }
      return;
    }

    // 3. Express / Connect / Node HTTP `(req, res, next)` (D1 + D2 + D3 — promise ALWAYS resolves)
    const nodeReq = arg1 as NodeIncomingMessageLike;
    const nodeRes = arg2 as NodeServerResponseLike;
    const next = arg3;
    try {
      const webReq = nodeReqToWebRequest(nodeReq);
      const verified = await tollbooth.verifyRequest(webReq);

      if (!verified.ok) {
        const resp = verified.response;
        const bodyText = await resp.text();
        let bodyObj: unknown = bodyText;
        try {
          bodyObj = JSON.parse(bodyText);
        } catch {
          // Keep raw string fallback
        }
        writeResponseToNodeRes(nodeRes, resp.status, resp.headers, bodyObj);
        return;
      }

      nodeReq.cryptoSlip = verified.context;
      nodeReq.cryptoSlipReceipt = verified.context.receipt;
      const receiptVal = encodeReceiptHeaderValue(verified.context.receipt);
      const origSetHeader = nodeRes.setHeader?.bind(nodeRes);
      const existingVary =
        typeof nodeRes.getHeader === 'function' ? nodeRes.getHeader('Vary') : undefined;
      nodeRes.setHeader(X_PAYMENT_RECEIPT_HEADER, receiptVal);
      nodeRes.setHeader('Cache-Control', 'private, no-store');
      nodeRes.setHeader('Vary', mergeVaryHeader(existingVary));

      // Guard downstream handlers from weakening Cache-Control or Vary on paid Node responses (D3)
      if (origSetHeader) {
        try {
          nodeRes.setHeader = (name: string, value: string | number | readonly string[]) => {
            if (String(name).toLowerCase() === 'cache-control') {
              return origSetHeader(name, 'private, no-store');
            }
            if (String(name).toLowerCase() === 'vary') {
              const currentVary =
                typeof nodeRes.getHeader === 'function' ? nodeRes.getHeader('Vary') : undefined;
              const merged =
                mergeVaryHeader(currentVary) === '*' ? '*' : mergeVaryHeader(value);
              return origSetHeader(name, merged);
            }
            return origSetHeader(name, value);
          };
        } catch {
          // Ignore non-writable setHeader mocks
        }
      }

      next?.();
    } catch (err) {
      if (err instanceof TollboothInputError) {
        if (nodeRes && typeof nodeRes.setHeader === 'function') {
          writeResponseToNodeRes(
            nodeRes,
            err.status,
            {
              'Content-Type': 'application/json; charset=utf-8',
              'Cache-Control': 'no-store',
              [X_CRYPTOSLIP_ERROR_HEADER]: err.code,
            },
            { ok: false, code: err.code, error: fixedErrorMessage(err.code) },
          );
        }
        return;
      }
      reportError(err, 'internal_error');
      if (typeof next === 'function') {
        next(err);
        return;
      }
      if (nodeRes && typeof nodeRes.setHeader === 'function') {
        writeResponseToNodeRes(
          nodeRes,
          500,
          { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
          { ok: false, code: 'internal_error', error: fixedErrorMessage('internal_error') },
        );
      }
    }
  };
}

// ============================================================================
// Confirmed-Payment, On-Chain-Checked, Write-Ahead Refund Helpers (`D4`)
// ============================================================================

export type RefundRefusalCode =
  | 'below_minimum'
  | 'wrong_chain'
  | 'already_refunded'
  | 'refund_in_flight'
  | 'slip_not_backed'
  | 'slip_already_issued'
  | 'slip_in_flight'
  | 'hook_failed'
  | 'store_unavailable';

export interface MintedRefundSlipDescriptor {
  slipId: string | bigint;
  claimKey: Hex;
}

export interface IssueRefundSlipOptions {
  /** Confirmed settlement context returned by `verifyRequest` / `withCryptoSlip`. */
  settlement: CryptoSlipSettlementContext;
  /** Actual metered atomic usage (`0n <= usedNetAmount <= settlement.netAmount`). */
  usedNetAmount: bigint;
  /** Base `8453` RPC client used to verify `chainId === 8453` and on-chain `slips(slipId)`. */
  publicClient: TollboothPublicClient;
  /** Shared/process replay store (typically `tollbooth.replayStore`). */
  replayStore: PaymentReplayStore;
  /** Vault holding the refund slip (`default: 'v33'`). Asset stays locked to `settlement.asset`. */
  refundVault?: 'v33' | 'v32';
  /** On-chain valid lock: `NO_TAKE_BACK_LOCK` (`9_999_999_999n`, default per O2) or `0n`. */
  refundLock?: 0n | 9_999_999_999n;
  /** Retention TTL for `refund:<paymentKey>` in seconds (`default: 2_592_000` [30d], min `86_400`). */
  refundTtlSec?: number;
  /** Optional error sink for secondary store commit/release failures. */
  onError?: (err: unknown, info: { code: string }) => void;
  /** Optional deterministic clock (Unix seconds). */
  nowSec?: () => number;
  /** Source of the refund slip (minted per call, premade `(slipId, claimKey)`, or open link). */
  source:
    | {
        kind: 'mint';
        mintRefundSlip: (p: {
          refundDelta: bigint;
          asset: SdkAssetSymbol;
          vault: 'v33' | 'v32';
          cancelLockedUntil: 0n | 9_999_999_999n;
        }) => Promise<MintedRefundSlipDescriptor>;
      }
    | { kind: 'premade'; slipId: string | bigint; claimKey: Hex }
    | { kind: 'link'; slipUrl: string };
  /** Mandatory write-ahead persistence hook invoked BEFORE the refund link leaves the server. */
  onRefundIssued: (r: IssuedRefundSlip) => void | Promise<void>;
  origin?: string;
  note?: string;
}

export interface IssuedRefundSlip {
  paymentKey: string;
  slipId: string;
  vault: 'v33' | 'v32';
  asset: SdkAssetSymbol;
  amount: bigint;
  slipUrl: string;
  claimAddress: Address;
  cancelLockedUntil: 0n | 9_999_999_999n;
}

export type IssueRefundSlipResult =
  | { issued: true; refund: IssuedRefundSlip }
  | { issued: false; reason: RefundRefusalCode };

export type AttachRefundSlipHeaderOptions = IssueRefundSlipOptions & {
  /**
   * When `false` (`default`, owner decision O1), only `X-Payment-Refund-Slip-Id` and
   * `X-Payment-Refund-Amount` are placed in headers; put `refund.slipUrl` in the response body.
   * Set `true` only if TLS and proxy/CDN log scrubbing are under your control.
   */
  includeClaimLinkInHeader?: boolean;
};

/** @deprecated Removed in 2.0; passing legacy v1 refund fields throws `TollboothConfigError('REFUND_OPTIONS_REPLACED')`. */
export interface LegacyAttachRefundSlipHeaderOptions {
  settlement?: never;
  asset?: AnyAssetSymbol;
  vault?: 'v33' | 'v32';
  origin?: string;
  refundDelta?: bigint;
  paidNetAmount?: bigint;
  usedNetAmount?: bigint;
  refundSlipUrl?: string;
  slipId?: string | bigint | number;
  claimKey?: Hex | string;
  mintRefundSlip?: (...args: any[]) => any;
  note?: string;
}

const REMOVED_LEGACY_REFUND_KEYS = [
  'asset',
  'vault',
  'refundDelta',
  'paidNetAmount',
  'refundSlipUrl',
  'slipId',
  'claimKey',
  'mintRefundSlip',
] as const;

const REFUND_SLIP_RETENTION_TTL_SEC = 31_536_000; // 365 days

/**
 * Issues at most ONE verified refund slip per confirmed payment (`D4`), verifying the refund slip
 * on Base (`ACTIVE`, matching asset, exact `refundDelta`, matching `claimSigner` & `cancelLockedUntil`)
 * and running `onRefundIssued` write-ahead before returning the key.
 */
export async function issueRefundSlip(o: IssueRefundSlipOptions): Promise<IssueRefundSlipResult> {
  // Step 1: Confirmed settlement check
  if (
    !o ||
    typeof o !== 'object' ||
    !o.settlement ||
    o.settlement.confirmed !== true ||
    typeof o.settlement.paymentKey !== 'string' ||
    o.settlement.paymentKey.length === 0
  ) {
    throw new TollboothConfigError(
      'SETTLEMENT_REQUIRED',
      'issueRefundSlip requires a confirmed CryptoSlipSettlementContext with paymentKey',
    );
  }
  if (
    !o.replayStore ||
    typeof o.replayStore.tryAcquire !== 'function' ||
    typeof o.replayStore.commit !== 'function' ||
    typeof o.replayStore.release !== 'function'
  ) {
    throw new TollboothConfigError(
      'REPLAY_STORE_INVALID',
      'issueRefundSlip requires a PaymentReplayStore with tryAcquire, commit, and release',
    );
  }
  if (o.refundTtlSec !== undefined) {
    if (
      typeof o.refundTtlSec !== 'number' ||
      !Number.isSafeInteger(o.refundTtlSec) ||
      o.refundTtlSec <= 0
    ) {
      throw new TollboothConfigError(
        'REFUND_TTL_INVALID',
        'refundTtlSec must be a positive safe integer',
      );
    }
  }
  if (typeof o.onRefundIssued !== 'function') {
    throw new TollboothConfigError(
      'HOOK_REQUIRED',
      'issueRefundSlip requires an onRefundIssued write-ahead persistence callback',
    );
  }
  if (!o.source || typeof o.source !== 'object') {
    throw new TollboothConfigError('SOURCE_INVALID', 'issueRefundSlip requires a valid source');
  }

  // Step 2: Cheap pre-validations BEFORE acquiring any lease or minting
  const asset = normalizeSdkAsset(o.settlement.asset);
  const refundVault: 'v33' | 'v32' = o.refundVault ?? (ISSUE_VAULT === 'v32' ? 'v32' : 'v33');
  if (refundVault !== 'v33' && refundVault !== 'v32') {
    throw new TollboothConfigError('VAULT_INVALID', 'refundVault must be "v33" or "v32"');
  }

  const expectedLock: 0n | 9_999_999_999n = o.refundLock ?? NO_TAKE_BACK_LOCK;
  if (expectedLock !== 0n && expectedLock !== NO_TAKE_BACK_LOCK) {
    throw new TollboothConfigError(
      'LOCK_INVALID',
      'refundLock must be strictly 9_999_999_999n (No take-back) or 0n (revocable)',
    );
  }

  if (
    typeof o.usedNetAmount !== 'bigint' ||
    o.usedNetAmount < 0n ||
    o.usedNetAmount > o.settlement.netAmount
  ) {
    throw new TollboothConfigError(
      'USED_AMOUNT_INVALID',
      'usedNetAmount must be a bigint between 0n and settlement.netAmount',
    );
  }

  const refundDelta = o.settlement.netAmount - o.usedNetAmount;
  const minimum = minSlipAmount(asset, refundVault);
  if (refundDelta <= 0n || refundDelta < minimum) {
    return { issued: false, reason: 'below_minimum' };
  }

  const origin = o.origin !== undefined ? validateAppOrigin(o.origin) : CANONICAL_SHARE_ORIGIN;
  const decimals = decimalsForAsset(asset);
  const humanRefundAmount = Number(formatUnits(refundDelta, decimals));

  // Dry-run encodeSlipUrl to validate origin first, then note, BEFORE any lease or on-chain mint
  try {
    encodeSlipUrl({
      id: '1',
      amount: humanRefundAmount,
      asset,
      vault: refundVault,
      mode: 'open',
      claimKey: ('0x' + '11'.repeat(32)) as Hex,
      cancelLockedUntil: Number(expectedLock),
      origin,
    });
  } catch (err) {
    throw new TollboothConfigError(
      'ORIGIN_INVALID',
      err instanceof Error ? err.message : 'Invalid origin for refund slip',
    );
  }
  if (o.note !== undefined) {
    try {
      encodeSlipUrl({
        id: '1',
        amount: humanRefundAmount,
        asset,
        vault: refundVault,
        mode: 'open',
        claimKey: ('0x' + '11'.repeat(32)) as Hex,
        cancelLockedUntil: Number(expectedLock),
        origin,
        note: o.note,
      });
    } catch (err) {
      throw new TollboothConfigError(
        'NOTE_INVALID',
        err instanceof Error ? err.message : 'Invalid note for refund slip',
      );
    }
  }

  // Pre-validate premade / link sources before touching replayStore
  let prevalidatedId: string | undefined;
  let prevalidatedKey: Hex | undefined;
  let prevalidatedClaimAddr: Address | undefined;

  if (o.source.kind === 'premade') {
    const idStr = parsePositiveDecimalOrInt(
      typeof o.source.slipId === 'bigint' ? o.source.slipId.toString(10) : o.source.slipId,
    );
    if (!idStr || typeof o.source.claimKey !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(o.source.claimKey)) {
      throw new TollboothConfigError('SOURCE_INVALID', 'premade source requires valid slipId and 32-byte claimKey');
    }
    try {
      prevalidatedClaimAddr = privateKeyToAccount(o.source.claimKey as Hex).address;
    } catch {
      throw new TollboothConfigError('SOURCE_INVALID', 'premade source claimKey is not a valid secp256k1 key');
    }
    prevalidatedId = idStr;
    prevalidatedKey = o.source.claimKey as Hex;
  } else if (o.source.kind === 'link') {
    let parsed: ReturnType<typeof parseSlipUrl>;
    try {
      assertFragmentSafeUrl(o.source.slipUrl);
      parsed = parseSlipUrl(o.source.slipUrl);
    } catch {
      throw new TollboothConfigError(
        'SOURCE_INVALID',
        'link source must be a valid fragment-only open slip URL for refundVault',
      );
    }
    if (
      !parsed ||
      parsed.mode !== 'open' ||
      !parsed.claimKey ||
      parsed.vault !== refundVault ||
      !parsePositiveDecimalOrInt(parsed.id)
    ) {
      throw new TollboothConfigError('SOURCE_INVALID', 'link source must be an open slip URL for refundVault');
    }
    try {
      prevalidatedClaimAddr = privateKeyToAccount(parsed.claimKey as Hex).address;
    } catch {
      throw new TollboothConfigError('SOURCE_INVALID', 'link source claimKey is invalid');
    }
    prevalidatedId = parsed.id;
    prevalidatedKey = parsed.claimKey as Hex;
  } else if (o.source.kind === 'mint') {
    if (typeof o.source.mintRefundSlip !== 'function') {
      throw new TollboothConfigError('SOURCE_INVALID', 'mint source requires mintRefundSlip function');
    }
  } else {
    throw new TollboothConfigError('SOURCE_INVALID', 'Unsupported refund source kind');
  }

  // Client completeness & chainId check
  if (
    !o.publicClient ||
    typeof o.publicClient.getChainId !== 'function' ||
    typeof o.publicClient.readContract !== 'function'
  ) {
    throw new TollboothConfigError(
      'CLIENT_INCOMPLETE',
      'issueRefundSlip publicClient must implement getChainId and readContract',
    );
  }
  let chainId: number;
  try {
    chainId = Number(await o.publicClient.getChainId());
  } catch {
    return { issued: false, reason: 'wrong_chain' };
  }
  if (chainId !== BASE_CHAIN_ID) {
    return { issued: false, reason: 'wrong_chain' };
  }

  const nowFn = o.nowSec ?? (() => Math.floor(Date.now() / 1000));
  const paymentKey = o.settlement.paymentKey;
  const refundKey = `refund:${paymentKey}`;
  const refundTtlSec = Math.max(86_400, o.refundTtlSec ?? 2_592_000);
  const vaultAddr = VAULTS[refundVault].address;
  const vaultAddrLower = vaultAddr.toLowerCase();

  const reportErr = (err: unknown, code: string) => {
    try {
      o.onError?.(err, { code });
    } catch {
      // Ignore
    }
  };

  // Step 3: Acquire `refund:<paymentKey>`
  let refundLease: string;
  try {
    const acq = await o.replayStore.tryAcquire(refundKey, { leaseSec: 180 });
    if (acq.state === 'settled') return { issued: false, reason: 'already_refunded' };
    if (acq.state === 'in_flight') return { issued: false, reason: 'refund_in_flight' };
    refundLease = acq.lease;
  } catch (err) {
    reportErr(err, 'store_unavailable');
    return { issued: false, reason: 'store_unavailable' };
  }

  let refundSlipKey: string | null = null;
  let refundSlipLease: string | null = null;
  let mintedDescriptor: RefundMintRecoveryDescriptor | null = null;
  let completed = false;

  // Unified post-mint recovery handler covering ALL of Steps 5–8 once an on-chain mint occurred
  const recoverPostMint = async (
    causeCode: string,
    causeErr?: unknown,
    builtRefund?: IssuedRefundSlip,
  ): Promise<never> => {
    if (causeErr) reportErr(causeErr, causeCode);
    const descriptor: RefundMintRecoveryDescriptor = {
      ...mintedDescriptor!,
      ...(builtRefund ? { refund: builtRefund } : {}),
    };
    // Best-effort commit refund:<paymentKey> as pending with full refundTtlSec (NEVER write raw claimKey!)
    try {
      await o.replayStore.commit(
        refundKey,
        refundLease,
        {
          status: 'pending',
          paymentKey,
          at: Math.floor(nowFn()),
          purpose: 'refund_mint_recovery',
        },
        { ttlSec: refundTtlSec },
      );
    } catch (commitErr) {
      reportErr(commitErr, 'refund_pending_commit_failed');
    }
    if (refundSlipKey && refundSlipLease) {
      try {
        await o.replayStore.release(refundSlipKey, refundSlipLease);
      } catch (relErr) {
        reportErr(relErr, 'refund_slip_release_failed');
      }
      refundSlipLease = null;
    }
    completed = true; // Prevent finally from releasing refund:<paymentKey> after an on-chain mint!
    throw new RefundMintRecoveryError(
      `Refund slip #${descriptor.slipId} was minted on Base but post-mint step failed (${causeCode}); recover descriptor from err.mintedDescriptor`,
      { paymentKey, causeCode, mintedDescriptor: descriptor },
    );
  };

  try {
    // Step 4: Obtain { slipId, claimKey }
    let slipIdStr: string;
    let claimKey: Hex;
    let claimAddress: Address;

    if (o.source.kind === 'mint') {
      const minted = await o.source.mintRefundSlip({
        refundDelta,
        asset,
        vault: refundVault,
        cancelLockedUntil: expectedLock,
      });
      const idStr = parsePositiveDecimalOrInt(
        typeof minted?.slipId === 'bigint' ? minted.slipId.toString(10) : minted?.slipId,
      );
      if (!idStr || typeof minted?.claimKey !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(minted.claimKey)) {
        throw new TollboothConfigError(
          'MINT_RESULT_INVALID',
          'mintRefundSlip must return valid slipId and 32-byte claimKey',
        );
      }
      slipIdStr = idStr;
      claimKey = minted.claimKey as Hex;
      mintedDescriptor = { slipId: slipIdStr, claimKey, vault: refundVault };
      try {
        claimAddress = privateKeyToAccount(claimKey).address;
      } catch (err) {
        return await recoverPostMint('invalid_minted_key', err);
      }
    } else {
      slipIdStr = prevalidatedId!;
      claimKey = prevalidatedKey!;
      claimAddress = prevalidatedClaimAddr!;
    }

    // Step 5: Verify on-chain slips(slipId) on refundVault (status, asset, amount, claimSigner, lock!)
    let onChainLock: bigint;
    try {
      const rawSlip = await o.publicClient.readContract({
        address: vaultAddr,
        abi: CRYPTO_SLIP_VAULT_V32_ABI,
        functionName: 'slips',
        args: [BigInt(slipIdStr)],
      });
      const parsedSlip = parseSlipRecordTuple(rawSlip);
      const expectedTokenLower = assetAddress(asset).toLowerCase();
      if (
        !parsedSlip ||
        parsedSlip.status !== SlipStatus.ACTIVE ||
        parsedSlip.asset.toLowerCase() !== expectedTokenLower ||
        parsedSlip.amount !== refundDelta ||
        parsedSlip.claimSigner.toLowerCase() !== claimAddress.toLowerCase() ||
        parsedSlip.cancelLockedUntil !== expectedLock
      ) {
        if (mintedDescriptor) {
          return await recoverPostMint('slip_not_backed');
        }
        return { issued: false, reason: 'slip_not_backed' };
      }
      onChainLock = parsedSlip.cancelLockedUntil;
    } catch (err) {
      if (mintedDescriptor) {
        return await recoverPostMint('slip_not_backed', err);
      }
      reportErr(err, 'slip_not_backed');
      return { issued: false, reason: 'slip_not_backed' };
    }

    // Step 6: Acquire `refund-slip:<vaultAddrLower>:<slipId>` (Note #3 key format!)
    refundSlipKey = `refund-slip:${vaultAddrLower}:${BigInt(slipIdStr).toString(10)}`;
    try {
      const slipAcq = await o.replayStore.tryAcquire(refundSlipKey, { leaseSec: 180 });
      if (slipAcq.state === 'settled') {
        if (mintedDescriptor) {
          return await recoverPostMint('slip_already_issued');
        }
        return { issued: false, reason: 'slip_already_issued' };
      }
      if (slipAcq.state === 'in_flight') {
        if (mintedDescriptor) {
          return await recoverPostMint('slip_in_flight');
        }
        return { issued: false, reason: 'slip_in_flight' };
      }
      refundSlipLease = slipAcq.lease;
    } catch (err) {
      if (mintedDescriptor) {
        return await recoverPostMint('store_unavailable', err);
      }
      reportErr(err, 'store_unavailable');
      return { issued: false, reason: 'store_unavailable' };
    }

    // Step 7: Build slipUrl using exact on-chain amount & cancelLockedUntil (never forging _cl9999999999 on 0n!)
    let slipUrl: string;
    try {
      const encoded = encodeSlipUrl({
        id: slipIdStr,
        amount: humanRefundAmount,
        asset,
        vault: refundVault,
        mode: 'open',
        claimKey,
        cancelLockedUntil: Number(onChainLock),
        origin,
        note: o.note,
      });
      slipUrl = encoded.webUrl;
    } catch (err) {
      if (mintedDescriptor) {
        return await recoverPostMint('encode_failed', err);
      }
      throw err;
    }

    const refund: IssuedRefundSlip = {
      paymentKey,
      slipId: slipIdStr,
      vault: refundVault,
      asset,
      amount: refundDelta,
      slipUrl,
      claimAddress,
      cancelLockedUntil: onChainLock as 0n | 9_999_999_999n,
    };

    // Step 8: Write-ahead persistence hook BEFORE the key can leave the server!
    try {
      await o.onRefundIssued(refund);
    } catch (err) {
      if (mintedDescriptor) {
        return await recoverPostMint('hook_failed', err, refund);
      }
      reportErr(err, 'hook_failed');
      return { issued: false, reason: 'hook_failed' };
    }

    // Step 9 (Note #3): Wrap BOTH commits individually; report errors via onError and still return issued refund
    completed = true;
    const at = Math.floor(nowFn());
    try {
      const okRefund = await o.replayStore.commit(
        refundKey,
        refundLease,
        { status: 'served', paymentKey, at, purpose: `refund:${refundVault}:${slipIdStr}` },
        { ttlSec: refundTtlSec },
      );
      if (!okRefund) {
        reportErr(new Error('refund commit returned false after onRefundIssued'), 'refund_commit_lost');
      }
    } catch (err) {
      reportErr(err, 'refund_commit_failed');
    }

    try {
      const okSlip = await o.replayStore.commit(
        refundSlipKey,
        refundSlipLease,
        { status: 'served', paymentKey, at, purpose: 'refund_slip' },
        { ttlSec: REFUND_SLIP_RETENTION_TTL_SEC },
      );
      if (!okSlip) {
        reportErr(new Error('refund-slip commit returned false after onRefundIssued'), 'refund_slip_commit_lost');
      }
    } catch (err) {
      reportErr(err, 'refund_slip_commit_failed');
    }

    // Step 10
    return { issued: true, refund };
  } finally {
    if (!completed) {
      if (refundSlipKey && refundSlipLease) {
        try {
          await o.replayStore.release(refundSlipKey, refundSlipLease);
        } catch (err) {
          reportErr(err, 'refund_slip_release_failed');
        }
      }
      if (!mintedDescriptor) {
        try {
          await o.replayStore.release(refundKey, refundLease);
        } catch (err) {
          reportErr(err, 'refund_release_failed');
        }
      }
    }
  }
}

/**
 * Attaches verified refund metadata headers to a paid HTTP response using `issueRefundSlip`.
 *
 * By default (`includeClaimLinkInHeader: false`, owner decision O1), only `X-Payment-Refund-Slip-Id`
 * and `X-Payment-Refund-Amount` are set in headers; place `refund.slipUrl` inside the JSON response
 * body instead so claim keys stay out of HTTP proxy/CDN logs.
 */
export async function attachRefundSlipHeader(
  response: Response,
  options: AttachRefundSlipHeaderOptions,
): Promise<Response>;
/** @deprecated Legacy v1 refund options were removed in 2.0 and throw `TollboothConfigError('REFUND_OPTIONS_REPLACED')`. */
export async function attachRefundSlipHeader(
  response: Response,
  options: LegacyAttachRefundSlipHeaderOptions,
): Promise<Response>;
export async function attachRefundSlipHeader(
  response: Response,
  options: AttachRefundSlipHeaderOptions | LegacyAttachRefundSlipHeaderOptions,
): Promise<Response> {
  if (!options || typeof options !== 'object') {
    throw new TollboothConfigError('REFUND_OPTIONS_REPLACED', 'attachRefundSlipHeader requires 2.0 IssueRefundSlipOptions');
  }
  const raw = options as unknown as Record<string, unknown>;
  for (const legacyKey of REMOVED_LEGACY_REFUND_KEYS) {
    if (legacyKey in raw && raw[legacyKey] !== undefined) {
      throw new TollboothConfigError(
        'REFUND_OPTIONS_REPLACED',
        `Legacy attachRefundSlipHeader option "${legacyKey}" was removed in 2.0; pass confirmed settlement, publicClient, replayStore, source, and onRefundIssued`,
      );
    }
  }

  const opts = options as AttachRefundSlipHeaderOptions;
  const result = await issueRefundSlip(opts);
  const headers = new Headers(response.headers);
  applyPaidPrivacyHeaders(headers);

  if (result.issued) {
    headers.set(X_PAYMENT_REFUND_SLIP_ID_HEADER, result.refund.slipId);
    headers.set(X_PAYMENT_REFUND_AMOUNT_HEADER, result.refund.amount.toString(10));
    if (opts.includeClaimLinkInHeader === true) {
      headers.set(X_PAYMENT_REFUND_SLIP_HEADER, result.refund.slipUrl);
    }
  } else {
    headers.set(X_PAYMENT_REFUND_STATUS_HEADER, result.reason);
  }

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

// ============================================================================
// Signed Partner Webhooks (`slip.claimed`, `slip.kept`, `checkout.paid`)
// ============================================================================

export type PartnerWebhookEventType = 'slip.claimed' | 'slip.kept' | 'checkout.paid';

export interface PartnerWebhookPayload {
  version: 1;
  id: string;
  event: PartnerWebhookEventType;
  partnerSlug: string;
  chainId: 8453;
  vault: string;
  vaultAddress: Address;
  slipId: string;
  consumedSlipIds?: string[];
  txHash: Hex;
  creator: Address;
  recipient?: Address | null;
  asset: string;
  assetAddress: Address;
  amount: string;
  grossAmount?: string;
  feeAmount?: string;
  netAmount?: string;
  timestamp: number;
}

export interface VerifyPartnerWebhookSignatureParams {
  rawBody: string | Uint8Array;
  signatureHeader: string | null | undefined;
  secret: string;
  /** Maximum allowed clock/replay skew in seconds (`default: 300`). */
  toleranceSeconds?: number;
  /** Optional deterministic current Unix timestamp in seconds (defaults to `Math.floor(Date.now() / 1000)`). */
  nowSeconds?: number;
}

const DEFAULT_PARTNER_WEBHOOK_TOLERANCE_SECONDS = 300;
const MAX_SIGNATURE_TAGS = 4;
const PARTNER_WEBHOOK_SIGNING_DOMAIN = 'cryptoslip-webhook-signing-v1';

function hex64ToBytes32(hexStr: string): Uint8Array | null {
  if (!/^[0-9a-fA-F]{64}$/.test(hexStr)) return null;
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = parseInt(hexStr.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Verifies `X-CryptoSLIP-Signature: t=<unixSec>,v1=<hmacSha256Hex>` over `${unixSec}.${rawBody}`
 * using constant-time 32-byte HMAC-SHA256 comparison and a timestamp replay window (`default 300s`).
 * Supports both explicit `partner.webhookSecret` and domain-separated partner signing key derivation
 * (`HMAC-SHA256('cryptoslip-webhook-signing-v1', rawPartnerKey)`). Leaked `sha256(rawPartnerKey)` digests never verify.
 */
export function verifyPartnerWebhookSignature(
  params: VerifyPartnerWebhookSignatureParams,
): boolean {
  const trimmedSecret = typeof params?.secret === 'string' ? params.secret.trim() : '';
  if (!trimmedSecret) {
    return false;
  }
  if (
    typeof params.signatureHeader !== 'string' ||
    params.signatureHeader.trim().length === 0 ||
    params.signatureHeader.length > 1024
  ) {
    return false;
  }
  const tolerance = params.toleranceSeconds ?? DEFAULT_PARTNER_WEBHOOK_TOLERANCE_SECONDS;
  if (!Number.isFinite(tolerance) || tolerance < 0) {
    return false;
  }

  let timestampSec: number | null = null;
  const v1Candidates: Uint8Array[] = [];
  for (const part of params.signatureHeader.split(',')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx <= 0) return false;
    const key = trimmed.slice(0, eqIdx).trim();
    const val = trimmed.slice(eqIdx + 1).trim();
    if (key === 't') {
      if (timestampSec !== null || !/^[1-9][0-9]{0,14}$/.test(val)) return false;
      const parsedTs = Number(val);
      if (!Number.isSafeInteger(parsedTs) || parsedTs <= 0) return false;
      timestampSec = parsedTs;
    } else if (key === 'v1') {
      if (v1Candidates.length >= MAX_SIGNATURE_TAGS) return false;
      const decoded = hex64ToBytes32(val);
      if (!decoded) return false;
      v1Candidates.push(decoded);
    }
  }

  if (timestampSec === null || v1Candidates.length === 0) {
    return false;
  }

  const nowSec = params.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (!Number.isFinite(nowSec) || nowSec <= 0 || Math.abs(nowSec - timestampSec) > tolerance) {
    return false;
  }

  const encoder = new TextEncoder();
  let bodyBytes: Uint8Array;
  if (typeof params.rawBody === 'string') {
    bodyBytes = encoder.encode(params.rawBody);
  } else if (params.rawBody instanceof Uint8Array) {
    bodyBytes = params.rawBody;
  } else {
    return false;
  }

  const prefixBytes = encoder.encode(`${timestampSec}.`);
  const signedBytes = new Uint8Array(prefixBytes.length + bodyBytes.length);
  signedBytes.set(prefixBytes, 0);
  signedBytes.set(bodyBytes, prefixBytes.length);

  const secretBytes = encoder.encode(trimmedSecret);
  const expectedDirect = hmac(sha256, secretBytes, signedBytes);
  const derivedSigningKeyHex = bytesToLowerHex(
    hmac(sha256, encoder.encode(PARTNER_WEBHOOK_SIGNING_DOMAIN), secretBytes),
  );
  const expectedDerived = hmac(sha256, encoder.encode(derivedSigningKeyHex), signedBytes);

  let matched = 0;
  for (const candidate of v1Candidates) {
    let diffDirect = 0;
    let diffDerived = 0;
    for (let i = 0; i < 32; i++) {
      diffDirect |= (candidate[i] ?? 0) ^ (expectedDirect[i] ?? 0);
      diffDerived |= (candidate[i] ?? 0) ^ (expectedDerived[i] ?? 0);
    }
    if (diffDirect === 0 || diffDerived === 0) {
      matched = 1;
    }
  }

  return matched === 1;
}
