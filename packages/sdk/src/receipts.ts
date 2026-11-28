import {
  decodeEventLog,
  formatUnits,
  getAddress,
  isAddress,
  isHex,
  keccak256,
  recoverMessageAddress,
  recoverTypedDataAddress,
  stringToHex,
  type Address,
  type Hex,
} from 'viem';
import {
  CRYPTO_SLIP_TRADE_ROUTER_V32_ABI,
  CRYPTO_SLIP_VAULT_V32_ABI,
  ERC20_PERMIT_EIP3009_ABI,
} from './abi.js';
import {
  BASE_CHAIN_ID,
  DEFAULT_CRYPTOSLIP_BUILDER_CODE,
  ERC8021_MARKER_HEX,
  VAULTS,
  assetAddress,
  computeProtocolFeeCeiling,
  decimalsForAsset,
  normalizeSdkAsset,
  tradeRouterForVault,
  vaultTagForAddress,
  type AnyAssetSymbol,
  type SdkAssetSymbol,
} from './constants.js';
import type { PaymentReplayRecord, PaymentReplayStore } from './replayStore.js';
import {
  issueReceiptFromVerifiedMatch,
  parseSlipRecordTuple,
  verifyPaymentMatchOnChain,
} from './internal/verifiedReceipt.js';

export type ReceiptSettlementType =
  | 'mint'
  | 'claim'
  | 'keep'
  | 'split_pay'
  | 'combine_pay'
  | 'swap_pay'
  | 'direct_transfer';

export type PayingSettlementType =
  | 'claim'
  | 'split_pay'
  | 'combine_pay'
  | 'swap_pay'
  | 'direct_transfer';

const ALL_SETTLEMENT_TYPES: ReadonlySet<string> = new Set<ReceiptSettlementType>([
  'mint',
  'claim',
  'keep',
  'split_pay',
  'combine_pay',
  'swap_pay',
  'direct_transfer',
]);

const DEFAULT_PAYING_SETTLEMENT_TYPES: readonly PayingSettlementType[] = [
  'claim',
  'split_pay',
  'combine_pay',
  'swap_pay',
  'direct_transfer',
];

const MAX_UINT256 = (1n << 256n) - 1n;
const ZERO_BYTES32 = ('0x' + '00'.repeat(32)) as Hex;

const EXCLUDED_DIRECT_SENDERS: ReadonlySet<string> = new Set([
  VAULTS.v33.address.toLowerCase(),
  VAULTS.v32.address.toLowerCase(),
  tradeRouterForVault('v33').toLowerCase(),
  tradeRouterForVault('v32').toLowerCase(),
]);

export type ReceiptVerifyCode =
  | 'EXPECTED_RECIPIENT_REQUIRED'
  | 'MIN_AMOUNT_INVALID'
  | 'MIN_AMOUNT_NEEDS_ASSET'
  | 'ISSUER_NOT_PINNED'
  | 'OPTIONS_INVALID'
  | 'BUNDLE_INVALID'
  | 'SETTLEMENT_TYPE_UNKNOWN'
  | 'SETTLEMENT_TYPE_NOT_ALLOWED'
  | 'NOT_A_PAYMENT'
  | 'RECIPIENT_MISMATCH'
  | 'ASSET_MISMATCH'
  | 'ORDER_FIELDS_INVALID'
  | 'ORDER_MISMATCH'
  | 'AMOUNT_INVALID'
  | 'DIRECT_FIELDS_INVALID'
  | 'BELOW_MINIMUM'
  | 'ISSUER_MISMATCH'
  | 'ISSUER_SIGNATURE_INVALID'
  | 'CLIENT_INCOMPLETE'
  | 'WRONG_CHAIN'
  | 'TX_FAILED'
  | 'BLOCK_MISMATCH'
  | 'BLOCK_UNAVAILABLE'
  | 'TIMESTAMP_MISMATCH'
  | 'PROOF_TOO_OLD'
  | 'NOT_CONFIRMED'
  | 'NO_MATCHING_PAYMENT'
  | 'TRANSFER_MISSING'
  | 'ASSET_UNVERIFIABLE'
  | 'AMBIGUOUS_PAYER'
  | 'AMOUNT_MISMATCH'
  | 'PAYER_MISMATCH'
  | 'RPC_ERROR';

const VERIFY_REASONS: Readonly<Record<ReceiptVerifyCode, string>> = {
  EXPECTED_RECIPIENT_REQUIRED: 'Expected recipient address is required to verify a payment receipt.',
  MIN_AMOUNT_INVALID: 'Minimum net amount must be a strictly positive integer.',
  MIN_AMOUNT_NEEDS_ASSET: 'Expected asset must be specified whenever a minimum net amount is set.',
  ISSUER_NOT_PINNED: 'Expected issuer address must be pinned when requiring a signature or order reference.',
  OPTIONS_INVALID: 'Receipt verification options contain an invalid parameter.',
  BUNDLE_INVALID: 'Receipt bundle is malformed or uses unsupported protocol metadata.',
  SETTLEMENT_TYPE_UNKNOWN: 'Receipt settlement type is not recognized.',
  SETTLEMENT_TYPE_NOT_ALLOWED: 'Receipt settlement type is not permitted by verification options.',
  NOT_A_PAYMENT: 'Keep and mint actions do not transfer value to a recipient and are not valid payments.',
  RECIPIENT_MISMATCH: 'Receipt recipient does not match the expected recipient address.',
  ASSET_MISMATCH: 'Receipt asset does not match the expected asset.',
  ORDER_FIELDS_INVALID: 'Receipt order reference and digest fields are inconsistent.',
  ORDER_MISMATCH: 'Receipt order reference does not match the expected order reference.',
  AMOUNT_INVALID: 'Receipt gross, fee, net, or slip identifier fields are invalid.',
  DIRECT_FIELDS_INVALID: 'Direct transfer receipt must use slip identifier 0, zero fee, and equal gross and net amounts.',
  BELOW_MINIMUM: 'Receipt net amount is below the required minimum.',
  ISSUER_MISMATCH: 'Receipt issuer address does not match the pinned expected issuer.',
  ISSUER_SIGNATURE_INVALID: 'Receipt issuer signature is missing or invalid.',
  CLIENT_INCOMPLETE: 'Verification RPC client is missing a required chain-read method.',
  WRONG_CHAIN: 'Verification RPC client is not connected to Base (chain ID 8453).',
  TX_FAILED: 'On-chain transaction reverted or did not succeed.',
  BLOCK_MISMATCH: 'Receipt block number does not match the confirmed transaction block.',
  BLOCK_UNAVAILABLE: 'Unable to fetch the confirmed block header from Base.',
  TIMESTAMP_MISMATCH: 'Receipt block timestamp does not match the confirmed block header.',
  PROOF_TOO_OLD: 'Confirmed payment block is older than the allowed maximum proof age.',
  NOT_CONFIRMED: 'Transaction does not yet meet the required confirmation depth.',
  NO_MATCHING_PAYMENT: 'No matching on-chain payment settlement to the recipient was found in the transaction.',
  TRANSFER_MISSING: 'Expected canonical token transfer to the recipient was not found in the transaction.',
  ASSET_UNVERIFIABLE: 'Unable to verify the on-chain slip record asset and settled status.',
  AMBIGUOUS_PAYER: 'Multiple direct senders paid the recipient in one transaction; specify expectedPayer.',
  AMOUNT_MISMATCH: 'Receipt gross, fee, or net amounts do not match the confirmed on-chain payment.',
  PAYER_MISMATCH: 'On-chain payment sender or slip signer does not match the expected payer.',
  RPC_ERROR: 'Base RPC request failed during payment receipt verification.',
};

function verifyFail(
  code: ReceiptVerifyCode,
  extra?: Partial<VerifyPaymentReceiptResult>,
): VerifyPaymentReceiptResult {
  return {
    valid: false,
    code,
    reason: VERIFY_REASONS[code],
    ...extra,
  };
}

export class ReceiptIssueError extends Error {
  readonly code: ReceiptVerifyCode;

  constructor(code: ReceiptVerifyCode, message?: string) {
    super(message ?? VERIFY_REASONS[code]);
    this.name = 'ReceiptIssueError';
    this.code = code;
  }
}

export class ReceiptExportError extends Error {
  readonly code: 'DUPLICATE_TRANSACTION';

  constructor(code: 'DUPLICATE_TRANSACTION', message?: string) {
    super(message ?? 'Duplicate transaction and recipient detected in CSV receipt export.');
    this.name = 'ReceiptExportError';
    this.code = code;
  }
}

export interface PaymentReceiptBundleV1 {
  version: 1;
  chainId: 8453;
  vault: 'v33' | 'v32';
  vaultAddress: Address;
  slipId: string;
  txHash: Hex;
  blockNumber: number;
  blockTimestamp: number;
  settlementType: ReceiptSettlementType;
  asset: SdkAssetSymbol;
  grossAmount: string;
  feeAmount: string;
  netAmount: string;
  recipient: Address;
  merchantLabel?: string;
  orderId?: string;
  orderDigest?: Hex;
  builderCode: 'bc_ea68lz8s';
  issuedAt: string;
  issuer?: Address;
  signature?: Hex;
}

export const PAYMENT_RECEIPT_EIP712_TYPES = {
  PaymentReceiptV1: [
    { name: 'version', type: 'uint8' },
    { name: 'chainId', type: 'uint256' },
    { name: 'vault', type: 'string' },
    { name: 'vaultAddress', type: 'address' },
    { name: 'slipId', type: 'string' },
    { name: 'txHash', type: 'bytes32' },
    { name: 'blockNumber', type: 'uint256' },
    { name: 'blockTimestamp', type: 'uint256' },
    { name: 'settlementType', type: 'string' },
    { name: 'asset', type: 'string' },
    { name: 'grossAmount', type: 'uint256' },
    { name: 'feeAmount', type: 'uint256' },
    { name: 'netAmount', type: 'uint256' },
    { name: 'recipient', type: 'address' },
    { name: 'merchantLabel', type: 'string' },
    { name: 'orderId', type: 'string' },
    { name: 'orderDigest', type: 'bytes32' },
    { name: 'builderCode', type: 'string' },
    { name: 'issuedAt', type: 'string' },
  ],
} as const;

export interface ReceiptIssuerSigner {
  address?: Address | string;
  getAddress?: () => Promise<string> | string;
  signTypedData?: (params: any, maybeTypes?: any, maybeValue?: any) => Promise<string>;
  signMessage?: (message: any) => Promise<string>;
}

export interface CreateSignedPaymentReceiptInput {
  vault?: 'v33' | 'v32';
  vaultAddress?: Address | string;
  slipId: string | bigint | number;
  txHash: Hex | string;
  blockNumber: number | bigint;
  blockTimestamp: number | bigint;
  settlementType: ReceiptSettlementType;
  asset: AnyAssetSymbol | string;
  grossAmount: bigint | string;
  feeAmount?: bigint | string;
  netAmount: bigint | string;
  recipient: Address | string;
  merchantLabel?: string;
  orderId?: string;
  orderDigest?: Hex;
  issuedAt?: string;
  signer?: ReceiptIssuerSigner;
}

export type IssueVerifiedPaymentReceiptInput = Omit<
  CreateSignedPaymentReceiptInput,
  'grossAmount' | 'feeAmount' | 'netAmount' | 'blockNumber' | 'blockTimestamp' | 'signer'
> & {
  blockNumber?: number;
  payer?: Address;
};

export interface PaymentReceiptLogLike {
  address: string;
  topics: readonly Hex[] | Hex[];
  data: Hex;
}

export interface PaymentReceiptTxReceiptLike {
  status: 'success' | 'reverted' | number | string;
  blockNumber: bigint | number;
  transactionHash?: Hex;
  logs: readonly PaymentReceiptLogLike[] | PaymentReceiptLogLike[];
}

export interface ReceiptVerificationPublicClient {
  getTransactionReceipt(args: { hash: Hex }): Promise<PaymentReceiptTxReceiptLike>;
  /** Required at runtime by `verifyPaymentReceiptOnChain` and `issueVerifiedPaymentReceipt`. */
  getBlock?(args: { blockNumber: bigint }): Promise<{ timestamp: bigint | number }>;
  /** Required at runtime by `verifyPaymentReceiptOnChain` and `issueVerifiedPaymentReceipt` (must return `8453`). */
  getChainId?(): Promise<number | bigint>;
  /** Required at runtime whenever `minConfirmations > 0`. */
  getBlockNumber?(): Promise<bigint | number>;
  /** Required at runtime for native `ETH` `direct_transfer` verification (`from` is validated at runtime). */
  getTransaction?(args: {
    hash: Hex;
  }): Promise<{ from?: Address | string; to?: Address | string | null; value?: bigint; input?: Hex }>;
  /** Required at runtime for all non-`direct_transfer` receipt types to verify `slips(slipId)` on Base. */
  readContract?(args: {
    address: Address;
    abi: readonly unknown[];
    functionName: string;
    args?: readonly unknown[];
  }): Promise<unknown>;
}

export interface VerifyPaymentReceiptOptions {
  expectedRecipient?: Address | string;
  minNetAmount?: bigint;
  expectedAsset?: AnyAssetSymbol | string;
  expectedOrderId?: string;
  expectedIssuer?: Address | string;
  requireIssuerSignature?: boolean;
  verifyBlockTimestamp?: boolean;
  maxTimestampSkewSec?: number;
  allowedSettlementTypes?: readonly ReceiptSettlementType[];
  expectedPayer?: Address | string;
  maxAgeSec?: number;
  minConfirmations?: number;
  nowSec?: () => number;
}

export interface VerifyPaymentReceiptResult {
  valid: boolean;
  code?: ReceiptVerifyCode;
  reason?: string;
  isPayment?: boolean;
  paymentKey?: string;
  txHash?: Hex;
  payer?: Address;
  claimSigner?: Address;
  asset?: SdkAssetSymbol;
  recipient?: Address;
  settlementType?: ReceiptSettlementType;
  verifiedNetAmount?: bigint;
  verifiedGrossAmount?: bigint;
  verifiedFeeAmount?: bigint;
  blockNumber?: number;
  blockTimestamp?: number;
  issuerVerified?: boolean;
  builderCodePresent?: boolean;
}

export interface PaymentMatch {
  settlementType: PayingSettlementType;
  paymentKey: string;
  eventIndex: number;
  slipIds: string[];
  vault: 'v33' | 'v32';
  netAmount: bigint;
  grossAmount?: bigint;
  feeAmount?: bigint;
  payer?: Address;
  expectedInputAsset?: Address;
  needsSlipRecord: string[];
}

export type RedeemPaymentReceiptResult =
  | { status: 'redeemed'; verification: VerifyPaymentReceiptResult; paymentKey: string }
  | { status: 'already_redeemed'; paymentKey: string; record: PaymentReplayRecord }
  | { status: 'in_flight'; paymentKey: string }
  | { status: 'invalid'; verification: VerifyPaymentReceiptResult }
  | { status: 'store_unavailable'; paymentKey: string };

function parseNonNegativeUintString(raw: bigint | string, field: string): string {
  const str = typeof raw === 'bigint' ? raw.toString(10) : String(raw ?? '').trim();
  if (!/^(?:0|[1-9]\d*)$/.test(str)) {
    throw new Error(`Invalid ${field}: expected base-10 non-negative integer units`);
  }
  return str;
}

function tryParseUint256(raw: unknown): bigint | null {
  if (typeof raw !== 'string' && typeof raw !== 'bigint') return null;
  const str = typeof raw === 'bigint' ? raw.toString(10) : raw.trim();
  if (!/^(?:0|[1-9]\d*)$/.test(str)) return null;
  const n = BigInt(str);
  if (n < 0n || n > MAX_UINT256) return null;
  return n;
}

function sanitizeReceiptLabel(raw: string | undefined, maxLen: number): string | undefined {
  if (!raw) return undefined;
  let out = '';
  for (let i = 0; i < raw.length; i++) {
    const c = raw.charCodeAt(i);
    out += c < 32 || c === 127 ? ' ' : raw[i]!;
  }
  const normalized = out.replace(/\s+/g, ' ').trim();
  const sliced = Array.from(normalized).slice(0, maxLen).join('').trim();
  return sliced || undefined;
}

function buildEventPaymentKey(txHashLower: string, eventIndex: number): string {
  return `cs1:${BASE_CHAIN_ID}:${txHashLower}:e${eventIndex}`;
}

function buildErc20DirectPaymentKey(
  txHashLower: string,
  tokenLower: string,
  payerLower: string,
  recipientLower: string,
): string {
  return `cs1:${BASE_CHAIN_ID}:${txHashLower}:t:${tokenLower}:${payerLower}:${recipientLower}`;
}

function buildEthDirectPaymentKey(txHashLower: string): string {
  return `cs1:${BASE_CHAIN_ID}:${txHashLower}:eth`;
}

export function computeOrderDigest(orderId: string): Hex {
  return keccak256(stringToHex(orderId));
}

export function buildPaymentReceiptTypedData(bundle: Omit<PaymentReceiptBundleV1, 'signature'>) {
  return {
    domain: {
      name: 'CryptoSLIP Payment Receipt',
      version: '1',
      chainId: BigInt(bundle.chainId),
      verifyingContract: getAddress(bundle.vaultAddress),
    },
    types: PAYMENT_RECEIPT_EIP712_TYPES,
    primaryType: 'PaymentReceiptV1' as const,
    message: {
      version: bundle.version,
      chainId: BigInt(bundle.chainId),
      vault: bundle.vault,
      vaultAddress: getAddress(bundle.vaultAddress),
      slipId: bundle.slipId,
      txHash: bundle.txHash,
      blockNumber: BigInt(bundle.blockNumber),
      blockTimestamp: BigInt(bundle.blockTimestamp),
      settlementType: bundle.settlementType,
      asset: bundle.asset,
      grossAmount: BigInt(bundle.grossAmount),
      feeAmount: BigInt(bundle.feeAmount),
      netAmount: BigInt(bundle.netAmount),
      recipient: getAddress(bundle.recipient),
      merchantLabel: bundle.merchantLabel ?? '',
      orderId: bundle.orderId ?? '',
      orderDigest: bundle.orderDigest ?? ZERO_BYTES32,
      builderCode: bundle.builderCode,
      issuedAt: bundle.issuedAt,
    },
  };
}

export function buildPaymentReceiptCanonicalMessage(
  bundle: Omit<PaymentReceiptBundleV1, 'signature'>,
): string {
  return [
    'CRYPTOSLIP_PAYMENT_RECEIPT_V1',
    `chainId:${bundle.chainId}`,
    `vault:${bundle.vault}:${getAddress(bundle.vaultAddress)}`,
    `slipId:${bundle.slipId}`,
    `txHash:${bundle.txHash.toLowerCase()}`,
    `block:${bundle.blockNumber}:${bundle.blockTimestamp}`,
    `type:${bundle.settlementType}`,
    `asset:${bundle.asset}`,
    `amounts:${bundle.grossAmount}:${bundle.feeAmount}:${bundle.netAmount}`,
    `recipient:${getAddress(bundle.recipient)}`,
    `order:${bundle.orderId ?? ''}:${bundle.orderDigest ?? ZERO_BYTES32}`,
    `builder:${bundle.builderCode}`,
    `issuedAt:${bundle.issuedAt}`,
  ].join('\n');
}

async function resolveSignerAddress(signer: ReceiptIssuerSigner): Promise<Address> {
  if (signer.address && isAddress(signer.address)) {
    return getAddress(signer.address);
  }
  if (typeof signer.getAddress === 'function') {
    const addr = await signer.getAddress();
    if (isAddress(addr)) return getAddress(addr);
  }
  throw new Error('Receipt signer does not expose a valid address');
}

async function signReceiptWithUniversalSigner(
  signer: ReceiptIssuerSigner,
  bundle: Omit<PaymentReceiptBundleV1, 'signature'>,
): Promise<Hex> {
  const typed = buildPaymentReceiptTypedData(bundle);
  if (typeof signer.signTypedData === 'function') {
    if (signer.signTypedData.length >= 3) {
      const ethersDomain = {
        name: typed.domain.name,
        version: typed.domain.version,
        chainId: Number(typed.domain.chainId),
        verifyingContract: typed.domain.verifyingContract,
      };
      const ethersTypes = {
        PaymentReceiptV1: [...PAYMENT_RECEIPT_EIP712_TYPES.PaymentReceiptV1],
      };
      const sig = await signer.signTypedData(ethersDomain, ethersTypes, typed.message);
      if (!isHex(sig)) throw new Error('Invalid EIP-712 signature returned by signer');
      return sig;
    }
    const sig = await signer.signTypedData({
      domain: {
        name: typed.domain.name,
        version: typed.domain.version,
        chainId: Number(typed.domain.chainId),
        verifyingContract: typed.domain.verifyingContract,
      },
      types: typed.types,
      primaryType: typed.primaryType,
      message: typed.message,
    });
    if (!isHex(sig)) throw new Error('Invalid EIP-712 signature returned by signer');
    return sig;
  }

  if (typeof signer.signMessage === 'function') {
    const canonical = buildPaymentReceiptCanonicalMessage(bundle);
    let sig: string;
    try {
      sig = await signer.signMessage({ message: canonical });
    } catch {
      sig = await signer.signMessage(canonical);
    }
    if (!isHex(sig)) throw new Error('Invalid EIP-191 signature returned by signer');
    return sig;
  }

  throw new Error('Receipt signer must implement signTypedData or signMessage');
}

/**
 * Creates a `PaymentReceiptBundleV1` structure without reading the chain; any service signing
 * receipts for others MUST use `issueVerifiedPaymentReceipt` so amounts and block data come from Base.
 */
export async function createSignedPaymentReceipt(
  input: CreateSignedPaymentReceiptInput,
): Promise<PaymentReceiptBundleV1> {
  const vaultTag: 'v33' | 'v32' = input.vault
    ? input.vault
    : input.vaultAddress
      ? (() => {
          const detected = vaultTagForAddress(input.vaultAddress);
          if (detected !== 'v33' && detected !== 'v32') {
            throw new Error(
              `Receipt vaultAddress must be canonical v33 or v32: ${input.vaultAddress}`,
            );
          }
          return detected;
        })()
      : 'v33';

  const expectedVaultAddr = VAULTS[vaultTag].address;
  if (input.vaultAddress && getAddress(input.vaultAddress) !== expectedVaultAddr) {
    throw new Error(`Vault tag ${vaultTag} does not match vaultAddress ${input.vaultAddress}`);
  }

  const txHashStr = String(input.txHash || '').trim();
  if (!/^0x[0-9a-fA-F]{64}$/.test(txHashStr)) {
    throw new Error('Invalid transaction hash for receipt');
  }
  if (!isAddress(input.recipient)) {
    throw new Error('Invalid recipient address for receipt');
  }

  const slipIdStr = parseNonNegativeUintString(
    typeof input.slipId === 'number' ? BigInt(input.slipId) : input.slipId,
    'slipId',
  );
  const blockNumber = Number(input.blockNumber);
  const blockTimestamp = Number(input.blockTimestamp);
  if (!Number.isSafeInteger(blockNumber) || blockNumber < 0) {
    throw new Error('Invalid blockNumber for receipt');
  }
  if (!Number.isSafeInteger(blockTimestamp) || blockTimestamp <= 0) {
    throw new Error('Invalid blockTimestamp for receipt');
  }

  const asset = normalizeSdkAsset(input.asset);
  const grossStr = parseNonNegativeUintString(input.grossAmount, 'grossAmount');
  const netStr = parseNonNegativeUintString(input.netAmount, 'netAmount');
  const grossBig = BigInt(grossStr);
  const netBig = BigInt(netStr);
  if (netBig <= 0n) {
    throw new Error('Receipt netAmount must be strictly positive');
  }
  const computedFee =
    input.feeAmount !== undefined
      ? BigInt(parseNonNegativeUintString(input.feeAmount, 'feeAmount'))
      : grossBig >= netBig
        ? grossBig - netBig
        : 0n;
  if (grossBig - computedFee !== netBig) {
    throw new Error('Receipt amounts inconsistent: grossAmount - feeAmount must equal netAmount');
  }

  const merchantLabel = sanitizeReceiptLabel(input.merchantLabel, 64);
  const orderId = sanitizeReceiptLabel(input.orderId, 128);
  const orderDigest = input.orderDigest ?? (orderId ? computeOrderDigest(orderId) : undefined);
  if (orderDigest && !/^0x[0-9a-fA-F]{64}$/.test(orderDigest)) {
    throw new Error('Invalid orderDigest: expected 32-byte hex');
  }

  const issuedAt = input.issuedAt ?? new Date().toISOString();

  const unsignedBundle: PaymentReceiptBundleV1 = {
    version: 1,
    chainId: BASE_CHAIN_ID,
    vault: vaultTag,
    vaultAddress: expectedVaultAddr,
    slipId: slipIdStr,
    txHash: txHashStr.toLowerCase() as Hex,
    blockNumber,
    blockTimestamp,
    settlementType: input.settlementType,
    asset,
    grossAmount: grossStr,
    feeAmount: computedFee.toString(10),
    netAmount: netStr,
    recipient: getAddress(input.recipient),
    ...(merchantLabel ? { merchantLabel } : {}),
    ...(orderId ? { orderId } : {}),
    ...(orderDigest ? { orderDigest: orderDigest.toLowerCase() as Hex } : {}),
    builderCode: DEFAULT_CRYPTOSLIP_BUILDER_CODE,
    issuedAt,
  };

  if (!input.signer) {
    return unsignedBundle;
  }

  const issuer = await resolveSignerAddress(input.signer);
  const withIssuer: PaymentReceiptBundleV1 = { ...unsignedBundle, issuer };
  const signature = await signReceiptWithUniversalSigner(input.signer, withIssuer);
  return { ...withIssuer, signature };
}

/**
 * Verifies the cryptographic EIP-712 (or EIP-191) `issuer` signature on a `PaymentReceiptBundleV1`.
 */
export async function verifyPaymentReceiptSignature(
  bundle: PaymentReceiptBundleV1,
): Promise<boolean> {
  if (!bundle || typeof bundle !== 'object') return false;
  if (!bundle.issuer || !bundle.signature) return false;
  if (!isAddress(bundle.issuer) || !isHex(bundle.signature)) return false;
  const expectedIssuer = getAddress(bundle.issuer).toLowerCase();
  const { signature, ...unsigned } = bundle;

  try {
    const typed = buildPaymentReceiptTypedData(unsigned);
    const recovered = await recoverTypedDataAddress({
      domain: {
        name: typed.domain.name,
        version: typed.domain.version,
        chainId: typed.domain.chainId,
        verifyingContract: typed.domain.verifyingContract,
      },
      types: typed.types,
      primaryType: typed.primaryType,
      message: typed.message,
      signature,
    });
    if (recovered.toLowerCase() === expectedIssuer) return true;
  } catch {
    // Fall through to EIP-191 canonical message verification
  }

  try {
    const canonical = buildPaymentReceiptCanonicalMessage(unsigned);
    const recoveredMsg = await recoverMessageAddress({ message: canonical, signature });
    return recoveredMsg.toLowerCase() === expectedIssuer;
  } catch {
    return false;
  }
}

/**
 * @internal
 * Pure multi-match log extractor shared by `verifyPaymentReceiptOnChain`, `issueVerifiedPaymentReceipt`,
 * and `createCryptoSlipTollbooth`. Returns every candidate paying event in log order so multi-payer
 * bundles (ERC-4337 / Multicall3) and mixed-asset vault transactions never shadow a later valid payment.
 */
export function findPaymentsInTransaction(input: {
  receipt: PaymentReceiptTxReceiptLike;
  tx: { from?: Address | string; to?: Address | string | null; value?: bigint } | null;
  txHash?: Hex;
  vault?: 'v33' | 'v32';
  settlementTypes?: readonly PayingSettlementType[];
  asset: SdkAssetSymbol;
  recipient: Address;
  slipId?: bigint;
  payer?: Address;
}): PaymentMatch[] {
  const rawTxHash = input.txHash ?? input.receipt.transactionHash;
  const txHashLower =
    typeof rawTxHash === 'string' && /^0x[0-9a-fA-F]{64}$/.test(rawTxHash)
      ? rawTxHash.toLowerCase()
      : ZERO_BYTES32;
  const recipientChecksum = getAddress(input.recipient);
  const recipientLower = recipientChecksum.toLowerCase();
  const expectedTokenLower = assetAddress(input.asset).toLowerCase();
  const allowedVaults: readonly ('v33' | 'v32')[] = input.vault ? [input.vault] : ['v33', 'v32'];
  const allowedTypes = new Set<PayingSettlementType>(
    input.settlementTypes ?? DEFAULT_PAYING_SETTLEMENT_TYPES,
  );
  const payerFilterLower = input.payer ? getAddress(input.payer).toLowerCase() : undefined;

  const vaultTagByAddr = new Map<string, 'v33' | 'v32'>();
  const routerTagByAddr = new Map<string, 'v33' | 'v32'>();
  for (const tag of allowedVaults) {
    vaultTagByAddr.set(VAULTS[tag].address.toLowerCase(), tag);
    routerTagByAddr.set(tradeRouterForVault(tag).toLowerCase(), tag);
  }

  const matches: PaymentMatch[] = [];
  const directBySender = new Map<
    string,
    { payer: Address; sum: bigint; firstEventIndex: number }
  >();

  const logs = Array.isArray(input.receipt.logs) ? input.receipt.logs : [];
  for (let idx = 0; idx < logs.length; idx++) {
    const log = logs[idx];
    if (!log || typeof log.address !== 'string' || !Array.isArray(log.topics) || log.topics.length === 0) {
      continue;
    }
    if (typeof log.data !== 'string' || !isHex(log.data)) continue;
    const addrLower = log.address.toLowerCase();

    // 1. TradeRouter `SlipSwappedAndPaid`
    const routerTag = routerTagByAddr.get(addrLower);
    if (routerTag && allowedTypes.has('swap_pay')) {
      try {
        const decoded = decodeEventLog({
          abi: CRYPTO_SLIP_TRADE_ROUTER_V32_ABI,
          data: log.data,
          topics: log.topics as [Hex, ...Hex[]],
        });
        if (
          decoded.eventName === 'SlipSwappedAndPaid' &&
          decoded.args.merchant.toLowerCase() === recipientLower &&
          decoded.args.outAsset.toLowerCase() === expectedTokenLower &&
          decoded.args.amountOut > 0n &&
          (input.slipId === undefined || decoded.args.inputSlipId === input.slipId)
        ) {
          const idStr = decoded.args.inputSlipId.toString(10);
          matches.push({
            settlementType: 'swap_pay',
            paymentKey: buildEventPaymentKey(txHashLower, idx),
            eventIndex: idx,
            slipIds: [idStr],
            vault: routerTag,
            netAmount: decoded.args.amountOut,
            grossAmount: decoded.args.amountOut,
            feeAmount: 0n,
            expectedInputAsset: getAddress(decoded.args.inAsset),
            needsSlipRecord: [idStr],
          });
        }
      } catch {
        // Ignore unrelated router logs
      }
    }

    // 2. Vault `SlipCashed` / `SlipSplitAndPaid` / `SlipsRearrangedAndPaid`
    const vaultTag = vaultTagByAddr.get(addrLower);
    if (
      vaultTag &&
      (allowedTypes.has('claim') || allowedTypes.has('split_pay') || allowedTypes.has('combine_pay'))
    ) {
      try {
        const decoded = decodeEventLog({
          abi: CRYPTO_SLIP_VAULT_V32_ABI,
          data: log.data,
          topics: log.topics as [Hex, ...Hex[]],
        });

        if (
          decoded.eventName === 'SlipCashed' &&
          allowedTypes.has('claim') &&
          decoded.args.recipient.toLowerCase() === recipientLower &&
          decoded.args.netPayout > 0n &&
          (input.slipId === undefined || decoded.args.slipId === input.slipId)
        ) {
          const idStr = decoded.args.slipId.toString(10);
          matches.push({
            settlementType: 'claim',
            paymentKey: buildEventPaymentKey(txHashLower, idx),
            eventIndex: idx,
            slipIds: [idStr],
            vault: vaultTag,
            netAmount: decoded.args.netPayout,
            needsSlipRecord: [idStr],
          });
        } else if (
          decoded.eventName === 'SlipSplitAndPaid' &&
          allowedTypes.has('split_pay') &&
          decoded.args.merchant.toLowerCase() === recipientLower &&
          decoded.args.paymentAmount > 0n &&
          (input.slipId === undefined || decoded.args.originalSlipId === input.slipId)
        ) {
          const gross = decoded.args.paymentAmount;
          const fee = computeProtocolFeeCeiling(gross);
          const net = gross > fee ? gross - fee : 0n;
          if (net > 0n) {
            const idStr = decoded.args.originalSlipId.toString(10);
            matches.push({
              settlementType: 'split_pay',
              paymentKey: buildEventPaymentKey(txHashLower, idx),
              eventIndex: idx,
              slipIds: [idStr],
              vault: vaultTag,
              netAmount: net,
              grossAmount: gross,
              feeAmount: fee,
              needsSlipRecord: [idStr],
            });
          }
        } else if (
          decoded.eventName === 'SlipsRearrangedAndPaid' &&
          allowedTypes.has('combine_pay') &&
          decoded.args.merchant.toLowerCase() === recipientLower &&
          decoded.args.consumedSlipIds.length > 0 &&
          decoded.args.paymentAmount > 0n &&
          (input.slipId === undefined || decoded.args.consumedSlipIds[0] === input.slipId)
        ) {
          const gross = decoded.args.paymentAmount;
          const fee = computeProtocolFeeCeiling(gross);
          const net = gross > fee ? gross - fee : 0n;
          if (net > 0n) {
            const ids = decoded.args.consumedSlipIds.map((id) => id.toString(10));
            matches.push({
              settlementType: 'combine_pay',
              paymentKey: buildEventPaymentKey(txHashLower, idx),
              eventIndex: idx,
              slipIds: ids,
              vault: vaultTag,
              netAmount: net,
              grossAmount: gross,
              feeAmount: fee,
              needsSlipRecord: ids,
            });
          }
        }
      } catch {
        // Ignore unrelated vault logs
      }
    }

    // 3. Direct ERC-20 Transfers (excluding all canonical vaults & trade routers per A4 rule 3)
    if (
      input.asset !== 'ETH' &&
      allowedTypes.has('direct_transfer') &&
      addrLower === expectedTokenLower
    ) {
      try {
        const decoded = decodeEventLog({
          abi: ERC20_PERMIT_EIP3009_ABI,
          data: log.data,
          topics: log.topics as [Hex, ...Hex[]],
        });
        if (decoded.eventName === 'Transfer') {
          const fromChecksum = getAddress(decoded.args.from);
          const fromLower = fromChecksum.toLowerCase();
          const toLower = decoded.args.to.toLowerCase();
          const val = BigInt(decoded.args.value);
          if (
            toLower === recipientLower &&
            val > 0n &&
            !EXCLUDED_DIRECT_SENDERS.has(fromLower) &&
            (!payerFilterLower || fromLower === payerFilterLower)
          ) {
            const existing = directBySender.get(fromLower);
            if (existing) {
              existing.sum += val;
            } else {
              directBySender.set(fromLower, {
                payer: fromChecksum,
                sum: val,
                firstEventIndex: idx,
              });
            }
          }
        }
      } catch {
        // Ignore unrelated token events
      }
    }
  }

  // Emit ERC-20 direct transfer matches in first-seen log order
  if (input.asset !== 'ETH' && allowedTypes.has('direct_transfer')) {
    const directVault = input.vault ?? 'v33';
    for (const [fromLower, entry] of directBySender) {
      if (entry.sum <= 0n) continue;
      matches.push({
        settlementType: 'direct_transfer',
        paymentKey: buildErc20DirectPaymentKey(
          txHashLower,
          expectedTokenLower,
          fromLower,
          recipientLower,
        ),
        eventIndex: entry.firstEventIndex,
        slipIds: [],
        vault: directVault,
        netAmount: entry.sum,
        grossAmount: entry.sum,
        feeAmount: 0n,
        payer: entry.payer,
        needsSlipRecord: [],
      });
    }
  }

  // Emit native ETH direct transfer match
  if (input.asset === 'ETH' && allowedTypes.has('direct_transfer') && input.tx) {
    const txTo = input.tx.to;
    const txFrom = input.tx.from;
    const txValue = input.tx.value;
    if (
      typeof txTo === 'string' &&
      isAddress(txTo) &&
      getAddress(txTo).toLowerCase() === recipientLower &&
      typeof txValue === 'bigint' &&
      txValue > 0n &&
      typeof txFrom === 'string' &&
      isAddress(txFrom)
    ) {
      const fromChecksum = getAddress(txFrom);
      if (!payerFilterLower || fromChecksum.toLowerCase() === payerFilterLower) {
        matches.push({
          settlementType: 'direct_transfer',
          paymentKey: buildEthDirectPaymentKey(txHashLower),
          eventIndex: -1,
          slipIds: [],
          vault: input.vault ?? 'v33',
          netAmount: txValue,
          grossAmount: txValue,
          feeAmount: 0n,
          payer: fromChecksum,
          needsSlipRecord: [],
        });
      }
    }
  }

  return matches;
}

/**
 * Cryptographic verification of a `PaymentReceiptBundleV1` against Base (`8453`).
 *
 * Stateless by design: answers whether the chain confirms the payment and returns its canonical
 * `paymentKey`. Use `redeemPaymentReceipt` with a `PaymentReplayStore` to enforce once-only delivery.
 * Never throws; every refusal returns `{ valid: false, code, reason }`.
 */
export async function verifyPaymentReceiptOnChain(
  publicClient: ReceiptVerificationPublicClient,
  bundle: PaymentReceiptBundleV1,
  options: VerifyPaymentReceiptOptions = {},
): Promise<VerifyPaymentReceiptResult> {
  try {
    // ---- A1. Caller options validation (before any RPC call) ----
    if (!options || typeof options !== 'object') {
      return verifyFail('EXPECTED_RECIPIENT_REQUIRED');
    }
    if (typeof options.expectedRecipient !== 'string' || !isAddress(options.expectedRecipient)) {
      return verifyFail('EXPECTED_RECIPIENT_REQUIRED');
    }
    const expectedRecipientChecksum = getAddress(options.expectedRecipient);
    const expectedRecipientLower = expectedRecipientChecksum.toLowerCase();

    let expectedAssetNorm: SdkAssetSymbol | undefined;
    if (options.expectedAsset !== undefined) {
      try {
        expectedAssetNorm = normalizeSdkAsset(options.expectedAsset);
      } catch {
        return verifyFail('OPTIONS_INVALID');
      }
    }

    if (options.minNetAmount !== undefined) {
      if (typeof options.minNetAmount !== 'bigint' || options.minNetAmount <= 0n) {
        return verifyFail('MIN_AMOUNT_INVALID');
      }
      if (options.expectedAsset === undefined) {
        return verifyFail('MIN_AMOUNT_NEEDS_ASSET');
      }
    }

    let expectedIssuerLower: string | undefined;
    if (options.expectedIssuer !== undefined) {
      if (typeof options.expectedIssuer !== 'string' || !isAddress(options.expectedIssuer)) {
        return verifyFail('OPTIONS_INVALID');
      }
      expectedIssuerLower = getAddress(options.expectedIssuer).toLowerCase();
    }
    if (
      (options.requireIssuerSignature === true || options.expectedOrderId !== undefined) &&
      !expectedIssuerLower
    ) {
      return verifyFail('ISSUER_NOT_PINNED');
    }

    let expectedPayerChecksum: Address | undefined;
    if (options.expectedPayer !== undefined) {
      if (typeof options.expectedPayer !== 'string' || !isAddress(options.expectedPayer)) {
        return verifyFail('OPTIONS_INVALID');
      }
      expectedPayerChecksum = getAddress(options.expectedPayer);
    }

    let allowedTypes: ReadonlySet<ReceiptSettlementType>;
    if (options.allowedSettlementTypes !== undefined) {
      if (
        !Array.isArray(options.allowedSettlementTypes) ||
        options.allowedSettlementTypes.length === 0 ||
        !options.allowedSettlementTypes.every(
          (t) => typeof t === 'string' && ALL_SETTLEMENT_TYPES.has(t),
        )
      ) {
        return verifyFail('OPTIONS_INVALID');
      }
      allowedTypes = new Set(options.allowedSettlementTypes);
    } else {
      allowedTypes = new Set<ReceiptSettlementType>(DEFAULT_PAYING_SETTLEMENT_TYPES);
    }

    for (const numOpt of [options.maxAgeSec, options.minConfirmations, options.maxTimestampSkewSec]) {
      if (numOpt !== undefined) {
        if (typeof numOpt !== 'number' || !Number.isSafeInteger(numOpt) || numOpt < 0) {
          return verifyFail('OPTIONS_INVALID');
        }
      }
    }

    // ---- A2. Bundle & client validation (before any RPC call) ----
    if (!bundle || typeof bundle !== 'object' || Array.isArray(bundle)) {
      return verifyFail('BUNDLE_INVALID');
    }
    if (
      !Number.isSafeInteger(bundle.blockNumber) ||
      bundle.blockNumber < 0 ||
      !Number.isSafeInteger(bundle.blockTimestamp) ||
      bundle.blockTimestamp <= 0 ||
      (bundle.orderId !== undefined && typeof bundle.orderId !== 'string') ||
      (bundle.orderDigest !== undefined && typeof bundle.orderDigest !== 'string') ||
      typeof bundle.issuedAt !== 'string' ||
      bundle.issuedAt.length === 0
    ) {
      return verifyFail('BUNDLE_INVALID');
    }
    if (
      bundle.version !== 1 ||
      bundle.chainId !== BASE_CHAIN_ID ||
      bundle.builderCode !== DEFAULT_CRYPTOSLIP_BUILDER_CODE ||
      (bundle.vault !== 'v33' && bundle.vault !== 'v32')
    ) {
      return verifyFail('BUNDLE_INVALID');
    }
    const canonicalVault = VAULTS[bundle.vault].address;
    if (
      typeof bundle.vaultAddress !== 'string' ||
      !isAddress(bundle.vaultAddress) ||
      getAddress(bundle.vaultAddress) !== canonicalVault
    ) {
      return verifyFail('BUNDLE_INVALID');
    }
    if (typeof bundle.txHash !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(bundle.txHash)) {
      return verifyFail('BUNDLE_INVALID');
    }
    if (typeof bundle.recipient !== 'string' || !isAddress(bundle.recipient)) {
      return verifyFail('BUNDLE_INVALID');
    }
    const txHashLower = bundle.txHash.toLowerCase() as Hex;
    const recipientChecksum = getAddress(bundle.recipient);
    const recipientLower = recipientChecksum.toLowerCase();

    if (typeof bundle.settlementType !== 'string' || !ALL_SETTLEMENT_TYPES.has(bundle.settlementType)) {
      return verifyFail('SETTLEMENT_TYPE_UNKNOWN');
    }
    const isNonPaymentType = bundle.settlementType === 'keep' || bundle.settlementType === 'mint';
    if (!allowedTypes.has(bundle.settlementType)) {
      return verifyFail(isNonPaymentType ? 'NOT_A_PAYMENT' : 'SETTLEMENT_TYPE_NOT_ALLOWED');
    }
    if (isNonPaymentType && options.minNetAmount !== undefined) {
      return verifyFail('NOT_A_PAYMENT');
    }

    if (recipientLower !== expectedRecipientLower) {
      return verifyFail('RECIPIENT_MISMATCH');
    }

    let asset: SdkAssetSymbol;
    try {
      asset = normalizeSdkAsset(bundle.asset);
    } catch {
      return verifyFail('BUNDLE_INVALID');
    }
    if (expectedAssetNorm && expectedAssetNorm !== asset) {
      return verifyFail('ASSET_MISMATCH');
    }

    if (bundle.orderDigest !== undefined && !bundle.orderId) {
      return verifyFail('ORDER_FIELDS_INVALID');
    }
    if (bundle.orderDigest !== undefined) {
      if (!/^0x[0-9a-fA-F]{64}$/.test(bundle.orderDigest)) {
        return verifyFail('ORDER_FIELDS_INVALID');
      }
      if (computeOrderDigest(bundle.orderId!).toLowerCase() !== bundle.orderDigest.toLowerCase()) {
        return verifyFail('ORDER_FIELDS_INVALID');
      }
    }

    const grossBig = tryParseUint256(bundle.grossAmount);
    const feeBig = tryParseUint256(bundle.feeAmount);
    const netBig = tryParseUint256(bundle.netAmount);
    const slipIdBig = tryParseUint256(bundle.slipId);
    if (
      grossBig === null ||
      feeBig === null ||
      netBig === null ||
      slipIdBig === null ||
      netBig <= 0n ||
      grossBig < feeBig ||
      grossBig - feeBig !== netBig
    ) {
      return verifyFail('AMOUNT_INVALID');
    }

    if (bundle.settlementType === 'direct_transfer') {
      if (slipIdBig !== 0n || feeBig !== 0n || grossBig !== netBig) {
        return verifyFail('DIRECT_FIELDS_INVALID');
      }
    }

    if (options.minNetAmount !== undefined && netBig < options.minNetAmount) {
      return verifyFail('BELOW_MINIMUM');
    }

    // A8: Issuer signature verification (before orderId comparison and RPC reads)
    let issuerVerified: boolean | undefined;
    if (expectedIssuerLower) {
      if (
        typeof bundle.issuer !== 'string' ||
        !isAddress(bundle.issuer) ||
        getAddress(bundle.issuer).toLowerCase() !== expectedIssuerLower
      ) {
        return verifyFail('ISSUER_MISMATCH');
      }
      if (typeof bundle.signature !== 'string' || !isHex(bundle.signature)) {
        return verifyFail('ISSUER_SIGNATURE_INVALID', { issuerVerified: false });
      }
      const sigOk = await verifyPaymentReceiptSignature(bundle);
      if (!sigOk) {
        return verifyFail('ISSUER_SIGNATURE_INVALID', { issuerVerified: false });
      }
      issuerVerified = true;
    } else if (bundle.issuer !== undefined || bundle.signature !== undefined) {
      const sigOk = await verifyPaymentReceiptSignature(bundle);
      if (!sigOk) {
        return verifyFail('ISSUER_SIGNATURE_INVALID');
      }
      // Without expectedIssuer, omit issuerVerified (F-RELAY-217)
    }

    if (options.expectedOrderId !== undefined && bundle.orderId !== options.expectedOrderId) {
      return verifyFail('ORDER_MISMATCH');
    }

    // A2.6: Fail-closed runtime client completeness check before any RPC call
    const minConfirmations = options.minConfirmations ?? 0;
    const needsReadContract = bundle.settlementType !== 'direct_transfer';
    const needsGetTransaction = bundle.settlementType === 'direct_transfer' && asset === 'ETH';
    if (
      !publicClient ||
      typeof publicClient.getTransactionReceipt !== 'function' ||
      typeof publicClient.getBlock !== 'function' ||
      typeof publicClient.getChainId !== 'function' ||
      (needsReadContract && typeof publicClient.readContract !== 'function') ||
      (needsGetTransaction && typeof publicClient.getTransaction !== 'function') ||
      (minConfirmations > 0 && typeof publicClient.getBlockNumber !== 'function')
    ) {
      return verifyFail('CLIENT_INCOMPLETE');
    }

    // ---- A3. Chain reads in exact order ----
    const chainIdRaw = await publicClient.getChainId();
    if (Number(chainIdRaw) !== BASE_CHAIN_ID) {
      return verifyFail('WRONG_CHAIN');
    }

    const txReceipt = await publicClient.getTransactionReceipt({ hash: txHashLower });
    if (!txReceipt) {
      return verifyFail('TX_FAILED');
    }
    const txSucceeded =
      txReceipt.status === 'success' || txReceipt.status === 1 || txReceipt.status === '0x1';
    if (!txSucceeded) {
      return verifyFail('TX_FAILED');
    }

    const onChainBlockNumber = Number(txReceipt.blockNumber);
    if (!Number.isSafeInteger(onChainBlockNumber) || onChainBlockNumber !== bundle.blockNumber) {
      return verifyFail('BLOCK_MISMATCH');
    }

    let blockInfo: { timestamp: bigint | number } | null = null;
    try {
      blockInfo = await publicClient.getBlock({ blockNumber: BigInt(onChainBlockNumber) });
    } catch {
      return verifyFail('BLOCK_UNAVAILABLE');
    }
    if (!blockInfo || blockInfo.timestamp === undefined || blockInfo.timestamp === null) {
      return verifyFail('BLOCK_UNAVAILABLE');
    }
    const verifiedBlockTimestamp = Number(blockInfo.timestamp);
    if (!Number.isSafeInteger(verifiedBlockTimestamp) || verifiedBlockTimestamp <= 0) {
      return verifyFail('BLOCK_UNAVAILABLE');
    }
    const maxSkew = options.maxTimestampSkewSec ?? 0;
    if (Math.abs(verifiedBlockTimestamp - bundle.blockTimestamp) > maxSkew) {
      return verifyFail('TIMESTAMP_MISMATCH');
    }

    const nowSec = options.nowSec ? Math.floor(options.nowSec()) : Math.floor(Date.now() / 1000);
    if (verifiedBlockTimestamp > nowSec + 120) {
      return verifyFail('TIMESTAMP_MISMATCH');
    }
    if (options.maxAgeSec !== undefined && nowSec - verifiedBlockTimestamp > options.maxAgeSec) {
      return verifyFail('PROOF_TOO_OLD');
    }

    if (minConfirmations > 0) {
      const headBlockNum = Number(await publicClient.getBlockNumber!());
      if (
        !Number.isSafeInteger(headBlockNum) ||
        headBlockNum < onChainBlockNumber ||
        headBlockNum - onChainBlockNumber < minConfirmations
      ) {
        return verifyFail('NOT_CONFIRMED');
      }
    }

    let txInfo: { from?: Address | string; to?: Address | string | null; value?: bigint; input?: Hex } | null =
      null;
    if (needsGetTransaction) {
      txInfo = await publicClient.getTransaction!({ hash: txHashLower });
    } else if (typeof publicClient.getTransaction === 'function') {
      txInfo = await publicClient.getTransaction({ hash: txHashLower }).catch(() => null);
    }

    const builderCodePresent =
      typeof txInfo?.input === 'string'
        ? txInfo.input.toLowerCase().endsWith(ERC8021_MARKER_HEX)
        : undefined;

    // ---- A6. Non-payment types (keep / mint) when explicitly allowed without minNetAmount ----
    if (isNonPaymentType) {
      const vaultAddrLower = canonicalVault.toLowerCase();
      const expectedTokenLower = assetAddress(asset).toLowerCase();
      let matched = false;
      let mintClaimSigner: Address | undefined;

      for (const log of txReceipt.logs) {
        if (!log || typeof log.address !== 'string' || log.address.toLowerCase() !== vaultAddrLower) {
          continue;
        }
        try {
          const decoded = decodeEventLog({
            abi: CRYPTO_SLIP_VAULT_V32_ABI,
            data: log.data,
            topics: log.topics as [Hex, ...Hex[]],
          });
          if (
            bundle.settlementType === 'mint' &&
            decoded.eventName === 'SlipMinted' &&
            decoded.args.slipId === slipIdBig &&
            decoded.args.asset.toLowerCase() === expectedTokenLower &&
            decoded.args.amount === netBig
          ) {
            matched = true;
            mintClaimSigner = getAddress(decoded.args.claimSigner);
            break;
          }
          if (
            bundle.settlementType === 'keep' &&
            decoded.eventName === 'SlipAccepted' &&
            decoded.args.slipId === slipIdBig &&
            decoded.args.newHolder.toLowerCase() === recipientLower
          ) {
            matched = true;
            break;
          }
        } catch {
          // Ignore non-matching logs
        }
      }
      if (!matched) {
        return verifyFail('NO_MATCHING_PAYMENT');
      }

      // Verify slip asset record on-chain
      try {
        const slipRaw = await publicClient.readContract!({
          address: canonicalVault,
          abi: CRYPTO_SLIP_VAULT_V32_ABI,
          functionName: 'slips',
          args: [slipIdBig],
        });
        const slipRec = parseSlipRecordTuple(slipRaw);
        if (!slipRec || slipRec.asset.toLowerCase() !== expectedTokenLower) {
          return verifyFail('ASSET_UNVERIFIABLE');
        }
      } catch {
        return verifyFail('ASSET_UNVERIFIABLE');
      }

      return {
        valid: true,
        isPayment: false,
        txHash: txHashLower,
        asset,
        recipient: recipientChecksum,
        settlementType: bundle.settlementType,
        blockNumber: onChainBlockNumber,
        blockTimestamp: verifiedBlockTimestamp,
        ...(mintClaimSigner ? { claimSigner: mintClaimSigner } : {}),
        ...(issuerVerified !== undefined ? { issuerVerified } : {}),
        ...(builderCodePresent !== undefined ? { builderCodePresent } : {}),
      };
    }

    // ---- A4. Paying settlement matching & verification ----
    const payingType = bundle.settlementType as PayingSettlementType;

    // ETH direct_transfer client-completeness check when tx.from is missing
    if (payingType === 'direct_transfer' && asset === 'ETH') {
      if (
        txInfo &&
        typeof txInfo.to === 'string' &&
        isAddress(txInfo.to) &&
        getAddress(txInfo.to).toLowerCase() === recipientLower &&
        typeof txInfo.value === 'bigint' &&
        txInfo.value > 0n &&
        (typeof txInfo.from !== 'string' || !isAddress(txInfo.from))
      ) {
        return verifyFail('CLIENT_INCOMPLETE');
      }
    }

    const candidates = findPaymentsInTransaction({
      receipt: txReceipt,
      tx: txInfo,
      txHash: txHashLower,
      vault: bundle.vault,
      settlementTypes: [payingType],
      asset,
      recipient: recipientChecksum,
      slipId: payingType === 'direct_transfer' ? undefined : slipIdBig,
      payer: expectedPayerChecksum,
    });

    if (candidates.length === 0) {
      // Distinguish PAYER_MISMATCH from NO_MATCHING_PAYMENT on direct transfers when expectedPayer was set
      if (payingType === 'direct_transfer' && expectedPayerChecksum) {
        const anyPayerCandidates = findPaymentsInTransaction({
          receipt: txReceipt,
          tx: txInfo,
          txHash: txHashLower,
          vault: bundle.vault,
          settlementTypes: ['direct_transfer'],
          asset,
          recipient: recipientChecksum,
        });
        if (anyPayerCandidates.length > 0) {
          return verifyFail('PAYER_MISMATCH');
        }
      }
      return verifyFail('NO_MATCHING_PAYMENT');
    }

    if (payingType === 'direct_transfer' && !expectedPayerChecksum && candidates.length > 1) {
      return verifyFail('AMBIGUOUS_PAYER');
    }

    let lastFailureCode: ReceiptVerifyCode = 'NO_MATCHING_PAYMENT';
    for (const candidate of candidates) {
      const checked = await verifyPaymentMatchOnChain({
        publicClient,
        receipt: txReceipt,
        match: candidate,
        asset,
        recipient: recipientChecksum,
        expectedPayer: expectedPayerChecksum,
      });
      if (!checked.ok) {
        lastFailureCode = checked.code;
        continue;
      }

      const verifiedMatch = checked.match;
      if (
        verifiedMatch.netAmount !== netBig ||
        verifiedMatch.grossAmount !== grossBig ||
        verifiedMatch.feeAmount !== feeBig
      ) {
        lastFailureCode = 'AMOUNT_MISMATCH';
        continue;
      }

      if (options.minNetAmount !== undefined && verifiedMatch.netAmount < options.minNetAmount) {
        return verifyFail('BELOW_MINIMUM');
      }

      return {
        valid: true,
        isPayment: true,
        paymentKey: verifiedMatch.paymentKey,
        txHash: txHashLower,
        asset,
        recipient: recipientChecksum,
        settlementType: payingType,
        ...(verifiedMatch.payer ? { payer: verifiedMatch.payer } : {}),
        verifiedNetAmount: verifiedMatch.netAmount,
        verifiedGrossAmount: verifiedMatch.grossAmount,
        verifiedFeeAmount: verifiedMatch.feeAmount,
        blockNumber: onChainBlockNumber,
        blockTimestamp: verifiedBlockTimestamp,
        ...(issuerVerified !== undefined ? { issuerVerified } : {}),
        ...(builderCodePresent !== undefined ? { builderCodePresent } : {}),
      };
    }

    return verifyFail(lastFailureCode);
  } catch {
    return verifyFail('RPC_ERROR');
  }
}

/**
 * A9: Verifies a payment receipt on Base AND marks its canonical `paymentKey` as served once in
 * `replayStore` under the shared `serve:<paymentKey>` namespace.
 */
export async function redeemPaymentReceipt(
  publicClient: ReceiptVerificationPublicClient,
  bundle: PaymentReceiptBundleV1,
  options: VerifyPaymentReceiptOptions & {
    replayStore: PaymentReplayStore;
    maxAgeSec?: number;
    purpose?: string;
  },
): Promise<RedeemPaymentReceiptResult> {
  if (!options || typeof options !== 'object' || !options.replayStore) {
    return { status: 'invalid', verification: verifyFail('OPTIONS_INVALID') };
  }
  const { replayStore, purpose: rawPurpose, ...verifyOpts } = options;
  const maxAgeSec = options.maxAgeSec ?? 86_400;

  const verification = await verifyPaymentReceiptOnChain(publicClient, bundle, {
    ...verifyOpts,
    maxAgeSec,
  });
  if (!verification.valid) {
    return { status: 'invalid', verification };
  }
  if (!verification.isPayment || !verification.paymentKey) {
    return { status: 'invalid', verification: verifyFail('NOT_A_PAYMENT') };
  }

  if (
    typeof replayStore.retainedSinceSec === 'number' &&
    verification.blockTimestamp !== undefined &&
    verification.blockTimestamp < replayStore.retainedSinceSec
  ) {
    return { status: 'invalid', verification: verifyFail('PROOF_TOO_OLD') };
  }

  const paymentKey = verification.paymentKey;
  const storeKey = `serve:${paymentKey}`;
  const purpose =
    typeof rawPurpose === 'string'
      ? Array.from(rawPurpose.trim()).slice(0, 64).join('') || undefined
      : undefined;

  let acquiredLease: string | null = null;
  try {
    const acquired = await replayStore.tryAcquire(storeKey, { leaseSec: 60 });
    if (acquired.state === 'settled') {
      return { status: 'already_redeemed', paymentKey, record: acquired.record };
    }
    if (acquired.state === 'in_flight') {
      return { status: 'in_flight', paymentKey };
    }
    acquiredLease = acquired.lease;

    const at = options.nowSec ? Math.floor(options.nowSec()) : Math.floor(Date.now() / 1000);
    const committed = await replayStore.commit(
      storeKey,
      acquired.lease,
      {
        status: 'served',
        paymentKey,
        txHash: verification.txHash ?? (bundle.txHash.toLowerCase() as Hex),
        at,
        ...(purpose ? { purpose } : {}),
      },
      { ttlSec: Math.max(600, maxAgeSec + 600) },
    );
    if (!committed) {
      return { status: 'in_flight', paymentKey };
    }
    acquiredLease = null;
    return { status: 'redeemed', verification, paymentKey };
  } catch {
    if (acquiredLease) {
      try {
        await replayStore.release(storeKey, acquiredLease);
      } catch {
        // Best-effort cleanup on store failure
      }
    }
    return { status: 'store_unavailable', paymentKey };
  }
}

/**
 * A10: Reads Base chain data first, verifies the matching payment settlement, fills `blockNumber`,
 * `blockTimestamp`, `grossAmount`, `feeAmount`, and `netAmount` strictly from confirmed on-chain
 * state, and only then builds (and optionally signs) the `PaymentReceiptBundleV1`.
 *
 * Refuses `keep` and `mint` (`ReceiptIssueError('NOT_A_PAYMENT')`).
 */
export async function issueVerifiedPaymentReceipt(
  publicClient: ReceiptVerificationPublicClient,
  input: IssueVerifiedPaymentReceiptInput,
  options?: { signer?: ReceiptIssuerSigner },
): Promise<{ bundle: PaymentReceiptBundleV1; paymentKey: string }> {
  if (!input || typeof input !== 'object') {
    throw new ReceiptIssueError('BUNDLE_INVALID');
  }
  if (input.settlementType === 'keep' || input.settlementType === 'mint') {
    throw new ReceiptIssueError('NOT_A_PAYMENT');
  }
  if (typeof input.settlementType !== 'string' || !ALL_SETTLEMENT_TYPES.has(input.settlementType)) {
    throw new ReceiptIssueError('SETTLEMENT_TYPE_UNKNOWN');
  }
  const payingType = input.settlementType as PayingSettlementType;

  const txHashStr = String(input.txHash ?? '').trim();
  if (!/^0x[0-9a-fA-F]{64}$/.test(txHashStr)) {
    throw new ReceiptIssueError('BUNDLE_INVALID');
  }
  const txHashLower = txHashStr.toLowerCase() as Hex;

  if (typeof input.recipient !== 'string' || !isAddress(input.recipient)) {
    throw new ReceiptIssueError('BUNDLE_INVALID');
  }
  const recipientChecksum = getAddress(input.recipient);

  let asset: SdkAssetSymbol;
  try {
    asset = normalizeSdkAsset(input.asset);
  } catch {
    throw new ReceiptIssueError('BUNDLE_INVALID');
  }

  if (input.vault !== undefined && input.vault !== 'v33' && input.vault !== 'v32') {
    throw new ReceiptIssueError('BUNDLE_INVALID');
  }
  let vaultFilter: 'v33' | 'v32' | undefined = input.vault;
  if (input.vaultAddress) {
    const detected = vaultTagForAddress(input.vaultAddress);
    if (detected !== 'v33' && detected !== 'v32') {
      throw new ReceiptIssueError('BUNDLE_INVALID');
    }
    if (vaultFilter && vaultFilter !== detected) {
      throw new ReceiptIssueError('BUNDLE_INVALID');
    }
    vaultFilter = detected;
  }

  if (input.orderDigest !== undefined) {
    const sanitizedOrderId = sanitizeReceiptLabel(input.orderId, 128);
    if (
      !sanitizedOrderId ||
      typeof input.orderDigest !== 'string' ||
      !/^0x[0-9a-fA-F]{64}$/.test(input.orderDigest) ||
      computeOrderDigest(sanitizedOrderId).toLowerCase() !== input.orderDigest.toLowerCase()
    ) {
      throw new ReceiptIssueError('ORDER_FIELDS_INVALID');
    }
  }

  const slipIdBig = tryParseUint256(
    typeof input.slipId === 'number' && Number.isSafeInteger(input.slipId) && input.slipId >= 0
      ? BigInt(input.slipId)
      : input.slipId,
  );
  if (slipIdBig === null) {
    throw new ReceiptIssueError('AMOUNT_INVALID');
  }
  if (payingType === 'direct_transfer' && slipIdBig !== 0n) {
    throw new ReceiptIssueError('DIRECT_FIELDS_INVALID');
  }
  if (input.blockNumber !== undefined) {
    if (!Number.isSafeInteger(input.blockNumber) || input.blockNumber < 0) {
      throw new ReceiptIssueError('BUNDLE_INVALID');
    }
  }

  let payerChecksum: Address | undefined;
  if (input.payer !== undefined) {
    if (typeof input.payer !== 'string' || !isAddress(input.payer)) {
      throw new ReceiptIssueError('OPTIONS_INVALID');
    }
    payerChecksum = getAddress(input.payer);
  }

  const needsReadContract = payingType !== 'direct_transfer';
  const needsGetTransaction = payingType === 'direct_transfer' && asset === 'ETH';
  if (
    !publicClient ||
    typeof publicClient.getTransactionReceipt !== 'function' ||
    typeof publicClient.getBlock !== 'function' ||
    typeof publicClient.getChainId !== 'function' ||
    (needsReadContract && typeof publicClient.readContract !== 'function') ||
    (needsGetTransaction && typeof publicClient.getTransaction !== 'function')
  ) {
    throw new ReceiptIssueError('CLIENT_INCOMPLETE');
  }

  let chainId: number;
  try {
    chainId = Number(await publicClient.getChainId());
  } catch {
    throw new ReceiptIssueError('RPC_ERROR');
  }
  if (chainId !== BASE_CHAIN_ID) {
    throw new ReceiptIssueError('WRONG_CHAIN');
  }

  let txReceipt: PaymentReceiptTxReceiptLike;
  try {
    txReceipt = await publicClient.getTransactionReceipt({ hash: txHashLower });
  } catch {
    throw new ReceiptIssueError('RPC_ERROR');
  }
  const txSucceeded =
    txReceipt &&
    (txReceipt.status === 'success' || txReceipt.status === 1 || txReceipt.status === '0x1');
  if (!txSucceeded) {
    throw new ReceiptIssueError('TX_FAILED');
  }

  const onChainBlockNumber = Number(txReceipt.blockNumber);
  if (!Number.isSafeInteger(onChainBlockNumber) || onChainBlockNumber < 0) {
    throw new ReceiptIssueError('BLOCK_MISMATCH');
  }
  if (input.blockNumber !== undefined && input.blockNumber !== onChainBlockNumber) {
    throw new ReceiptIssueError('BLOCK_MISMATCH');
  }

  let blockTimestamp: number;
  try {
    const blockInfo = await publicClient.getBlock({ blockNumber: BigInt(onChainBlockNumber) });
    blockTimestamp = Number(blockInfo?.timestamp);
  } catch {
    throw new ReceiptIssueError('BLOCK_UNAVAILABLE');
  }
  if (!Number.isSafeInteger(blockTimestamp) || blockTimestamp <= 0) {
    throw new ReceiptIssueError('BLOCK_UNAVAILABLE');
  }

  let txInfo: { from?: Address | string; to?: Address | string | null; value?: bigint } | null =
    null;
  if (needsGetTransaction) {
    try {
      txInfo = await publicClient.getTransaction!({ hash: txHashLower });
    } catch {
      throw new ReceiptIssueError('RPC_ERROR');
    }
    if (
      txInfo &&
      typeof txInfo.to === 'string' &&
      isAddress(txInfo.to) &&
      getAddress(txInfo.to).toLowerCase() === recipientChecksum.toLowerCase() &&
      typeof txInfo.value === 'bigint' &&
      txInfo.value > 0n &&
      (typeof txInfo.from !== 'string' || !isAddress(txInfo.from))
    ) {
      throw new ReceiptIssueError('CLIENT_INCOMPLETE');
    }
  }

  const candidates = findPaymentsInTransaction({
    receipt: txReceipt,
    tx: txInfo,
    txHash: txHashLower,
    vault: vaultFilter,
    settlementTypes: [payingType],
    asset,
    recipient: recipientChecksum,
    slipId: payingType === 'direct_transfer' ? undefined : slipIdBig,
    payer: payerChecksum,
  });

  if (candidates.length === 0) {
    if (payingType === 'direct_transfer' && payerChecksum) {
      const anyPayer = findPaymentsInTransaction({
        receipt: txReceipt,
        tx: txInfo,
        txHash: txHashLower,
        vault: vaultFilter,
        settlementTypes: ['direct_transfer'],
        asset,
        recipient: recipientChecksum,
      });
      if (anyPayer.length > 0) {
        throw new ReceiptIssueError('PAYER_MISMATCH');
      }
    }
    throw new ReceiptIssueError('NO_MATCHING_PAYMENT');
  }

  if (payingType === 'direct_transfer' && !payerChecksum && candidates.length > 1) {
    throw new ReceiptIssueError('AMBIGUOUS_PAYER');
  }

  let lastCode: ReceiptVerifyCode = 'NO_MATCHING_PAYMENT';
  for (const candidate of candidates) {
    const checked = await verifyPaymentMatchOnChain({
      publicClient,
      receipt: txReceipt,
      match: candidate,
      asset,
      recipient: recipientChecksum,
      expectedPayer: payerChecksum,
    });
    if (!checked.ok) {
      lastCode = checked.code;
      continue;
    }

    return issueReceiptFromVerifiedMatch({
      createBundle: createSignedPaymentReceipt,
      match: checked.match,
      txHash: txHashLower,
      blockNumber: onChainBlockNumber,
      blockTimestamp,
      asset,
      recipient: recipientChecksum,
      merchantLabel: input.merchantLabel,
      orderId: input.orderId,
      orderDigest: input.orderDigest,
      issuedAt: input.issuedAt,
      signer: options?.signer,
    });
  }

  throw new ReceiptIssueError(lastCode);
}

// ============================================================================
// CSV & Printable Obsidian/Pearl HTML Export (100% AGENTS.md Rule #3 Green-Zone)
// ============================================================================

export const PAYMENT_RECEIPT_CSV_HEADER =
  'IssuedAtUTC,BlockTimestampUTC,BlockNumber,SettlementType,Asset,GrossUnits,FeeUnits,NetUnits,FormattedNetAmount,Recipient,Vault,SlipId,TxHash,MerchantLabel,OrderId,BuilderCode,Issuer';

function escapeCsvCell(value: string | number | undefined): string {
  const raw = String(value ?? '');
  const formulaSafe = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  return `"${formulaSafe.replace(/"/g, '""')}"`;
}

function safeFormatUtcIso(unixSeconds: number): string {
  if (typeof unixSeconds !== 'number' || !Number.isFinite(unixSeconds)) {
    return 'Invalid timestamp';
  }
  const d = new Date(unixSeconds * 1000);
  if (Number.isNaN(d.getTime())) {
    return 'Invalid timestamp';
  }
  return d.toISOString();
}

export function formatReceiptHumanAmount(rawUnits: string | bigint, asset: SdkAssetSymbol): string {
  const decimals = decimalsForAsset(asset);
  const formatted = formatUnits(BigInt(rawUnits), decimals);
  if (asset === 'USDC') {
    const [whole = '0', frac = ''] = formatted.split('.');
    const twoDec = frac.length >= 2 ? frac.slice(0, 6).replace(/0+$/, '') : frac;
    const paddedFrac = twoDec.length < 2 ? twoDec.padEnd(2, '0') : twoDec;
    return `${whole}.${paddedFrac} USDC`;
  }
  const trimmed = formatted.includes('.') ? formatted.replace(/\.?0+$/, '') : formatted;
  return `${trimmed || '0'} ${asset}`;
}

export function formatReceiptCsvRow(bundle: PaymentReceiptBundleV1): string {
  const blockIso = safeFormatUtcIso(bundle.blockTimestamp);
  const humanNet = formatReceiptHumanAmount(bundle.netAmount, bundle.asset);
  return [
    escapeCsvCell(bundle.issuedAt),
    escapeCsvCell(blockIso),
    escapeCsvCell(bundle.blockNumber),
    escapeCsvCell(bundle.settlementType),
    escapeCsvCell(bundle.asset),
    escapeCsvCell(bundle.grossAmount),
    escapeCsvCell(bundle.feeAmount),
    escapeCsvCell(bundle.netAmount),
    escapeCsvCell(humanNet),
    escapeCsvCell(String(bundle.recipient ?? '').toLowerCase()),
    escapeCsvCell(bundle.vault),
    escapeCsvCell(bundle.slipId),
    escapeCsvCell(String(bundle.txHash ?? '').toLowerCase()),
    escapeCsvCell(bundle.merchantLabel ?? ''),
    escapeCsvCell(bundle.orderId ?? ''),
    escapeCsvCell(bundle.builderCode),
    escapeCsvCell(bundle.issuer ?? ''),
  ].join(',');
}

export function formatReceiptsCsv(
  bundles: readonly PaymentReceiptBundleV1[],
  options?: { allowSameTransaction?: boolean },
): string {
  if (!options?.allowSameTransaction) {
    const seen = new Set<string>();
    for (const b of bundles) {
      const pairKey = `${String(b.txHash ?? '').toLowerCase()}:${String(b.recipient ?? '').toLowerCase()}`;
      if (seen.has(pairKey)) {
        throw new ReceiptExportError(
          'DUPLICATE_TRANSACTION',
          'Duplicate transaction and recipient in CSV export; pass allowSameTransaction: true if intentional.',
        );
      }
      seen.add(pairKey);
    }
  }
  return [PAYMENT_RECEIPT_CSV_HEADER, ...bundles.map((b) => formatReceiptCsvRow(b))].join('\n');
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function shortHex(hex: string, head = 8, tail = 6): string {
  if (hex.length <= head + tail + 2) return hex;
  return `${hex.slice(0, head)}…${hex.slice(-tail)}`;
}

function humanSettlementLabel(settlementType: ReceiptSettlementType): string {
  switch (settlementType) {
    case 'mint':
      return 'Slip created';
    case 'claim':
      return 'Slip claimed to wallet';
    case 'keep':
      return 'Kept in Slips';
    case 'split_pay':
      return 'Fractional slip payment';
    case 'combine_pay':
      return 'Combined slip payment';
    case 'swap_pay':
      return 'Cross-asset slip payment';
    case 'direct_transfer':
      return 'Direct wallet payment';
    default:
      return 'Slip settlement';
  }
}

function isVerificationBoundToBundle(
  bundle: PaymentReceiptBundleV1,
  verification?: VerifyPaymentReceiptResult,
): boolean {
  if (!verification) return false;
  if (verification.valid !== true || verification.isPayment !== true) return false;
  if (typeof verification.paymentKey !== 'string' || verification.paymentKey.length === 0) {
    return false;
  }
  if (
    typeof verification.txHash !== 'string' ||
    typeof bundle.txHash !== 'string' ||
    verification.txHash.toLowerCase() !== bundle.txHash.toLowerCase()
  ) {
    return false;
  }
  if (
    typeof verification.recipient !== 'string' ||
    typeof bundle.recipient !== 'string' ||
    verification.recipient.toLowerCase() !== bundle.recipient.toLowerCase()
  ) {
    return false;
  }
  if (verification.asset !== bundle.asset) return false;
  if (verification.blockNumber !== bundle.blockNumber) return false;
  if (
    verification.verifiedNetAmount === undefined ||
    verification.verifiedNetAmount.toString(10) !== String(bundle.netAmount)
  ) {
    return false;
  }
  return true;
}

/**
 * Renders a self-contained, zero-external-request, print-ready Obsidian/Pearl HTML receipt
 * strictly obeying `AGENTS.md` Rule #3 & `DESIGN.md` tokens (`tabular-nums`, `#090B0A` Obsidian
 * canvas on screen, crisp `#FFFFFF` Pearl print stylesheet, zero forbidden custodial/jargon words).
 *
 * Shows the "Confirmed" pill ONLY when a matching `VerifyPaymentReceiptResult` from
 * `verifyPaymentReceiptOnChain` is passed as the second argument; otherwise renders
 * "Not checked on chain" and "Stated amount".
 */
export function renderPrintableReceiptHtml(
  bundle: PaymentReceiptBundleV1,
  verification?: VerifyPaymentReceiptResult,
): string {
  const isConfirmed = isVerificationBoundToBundle(bundle, verification);
  const netLabel = escapeHtml(formatReceiptHumanAmount(bundle.netAmount, bundle.asset));
  const grossLabel = escapeHtml(formatReceiptHumanAmount(bundle.grossAmount, bundle.asset));
  const feeLabel = escapeHtml(formatReceiptHumanAmount(bundle.feeAmount, bundle.asset));
  const methodLabel = escapeHtml(humanSettlementLabel(bundle.settlementType));
  const rawIso = safeFormatUtcIso(bundle.blockTimestamp);
  const settledIso = escapeHtml(
    rawIso === 'Invalid timestamp'
      ? rawIso
      : rawIso.replace('T', ' ').replace(/\.\d+Z$/, ' UTC'),
  );
  const recipientFull = escapeHtml(String(bundle.recipient ?? ''));
  const recipientShort = escapeHtml(shortHex(String(bundle.recipient ?? ''), 8, 6));
  const txFull = escapeHtml(String(bundle.txHash ?? ''));
  const txShort = escapeHtml(shortHex(String(bundle.txHash ?? ''), 10, 8));
  const vaultShort = escapeHtml(
    `${String(bundle.vault ?? '')} (${shortHex(String(bundle.vaultAddress ?? ''), 6, 4)})`,
  );
  const slipIdSafe = escapeHtml(String(bundle.slipId ?? ''));
  const blockNumSafe = escapeHtml(String(bundle.blockNumber ?? ''));
  const builderCodeSafe = escapeHtml(String(bundle.builderCode ?? ''));
  const pillText = isConfirmed ? 'Confirmed' : 'Not checked on chain';
  const amountCaption = isConfirmed ? 'Net settled' : 'Stated amount';

  const merchantRow = bundle.merchantLabel
    ? `<div class="meta-row"><span class="meta-key">Merchant</span><span class="meta-val">${escapeHtml(String(bundle.merchantLabel))}</span></div>`
    : '';
  const orderRow = bundle.orderId
    ? `<div class="meta-row"><span class="meta-key">Order reference</span><span class="meta-val mono">${escapeHtml(String(bundle.orderId))}</span></div>`
    : '';
  const issuerRow = bundle.issuer
    ? `<div class="meta-row"><span class="meta-key">Signed receipt</span><span class="meta-val mono" title="${escapeHtml(String(bundle.issuer))}">${escapeHtml(shortHex(String(bundle.issuer), 8, 6))}</span></div>`
    : '';

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Payment Receipt · CryptoSLIP</title>
<style>
  :root {
    --bg: #090B0A;
    --surface1: #111413;
    --surface2: #171B19;
    --accent: #5E6AD2;
    --periwinkle: #818CF8;
    --ink1: #F5F7F6;
    --ink2: #9CA49F;
    --hairline: rgba(255, 255, 255, 0.08);
    --catchlight: rgba(255, 255, 255, 0.14);
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    background: var(--bg);
    color: var(--ink1);
    font-family: -apple-system, BlinkMacSystemFont, "SF Pro Display", "SF Pro Text", "Segoe UI", Roboto, sans-serif;
    font-size: 16px;
    line-height: 1.45;
    font-variant-numeric: tabular-nums;
    padding: 32px 16px;
    display: flex;
    justify-content: center;
  }
  .receipt-frame {
    width: 100%;
    max-width: 480px;
    background: var(--surface1);
    border: 1px solid var(--hairline);
    border-top-color: var(--catchlight);
    border-radius: 24px;
    padding: 28px 24px;
  }
  .top-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin-bottom: 20px;
  }
  .brand-mark {
    font-size: 15px;
    font-weight: 700;
    letter-spacing: -0.01em;
    color: var(--ink1);
  }
  .verified-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 10px;
    border-radius: 9999px;
    background: rgba(129, 140, 248, 0.14);
    border: 1px solid rgba(129, 140, 248, 0.35);
    color: var(--periwinkle);
    font-size: 12px;
    font-weight: 700;
  }
  .hero-title {
    font-size: 24px;
    font-weight: 700;
    letter-spacing: -0.02em;
    color: var(--ink1);
  }
  .hero-sub {
    font-size: 15px;
    color: var(--ink2);
    margin-top: 4px;
  }
  .amount-stage {
    margin: 24px 0;
    padding: 20px;
    border-radius: 16px;
    background: var(--surface2);
    border: 1px solid var(--hairline);
  }
  .amount-caption {
    font-size: 13px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--ink2);
  }
  .amount-value {
    font-size: 36px;
    font-weight: 800;
    letter-spacing: -0.03em;
    color: var(--ink1);
    margin-top: 6px;
    font-variant-numeric: tabular-nums;
  }
  .tear-divider {
    border-top: 1px dashed rgba(255, 255, 255, 0.14);
    margin: 20px 0;
  }
  .meta-list {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  .meta-row {
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    gap: 16px;
    font-size: 15px;
  }
  .meta-key {
    color: var(--ink2);
    flex-shrink: 0;
  }
  .meta-val {
    color: var(--ink1);
    font-weight: 600;
    text-align: right;
    word-break: break-all;
    font-variant-numeric: tabular-nums;
  }
  .mono {
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 13px;
  }
  .foot-note {
    margin-top: 24px;
    padding-top: 16px;
    border-top: 1px solid var(--hairline);
    font-size: 13px;
    color: var(--ink2);
    text-align: center;
  }
  @media print {
    :root {
      --bg: #FFFFFF;
      --surface1: #FFFFFF;
      --surface2: #F6F8F7;
      --ink1: #090B0A;
      --ink2: #4A524E;
      --periwinkle: #3E4AB8;
      --hairline: #DDE2DF;
      --catchlight: #DDE2DF;
    }
    body { padding: 0; }
    .receipt-frame { max-width: 100%; border-color: #DDE2DF; }
    .tear-divider { border-top-color: #BFC7C2; }
  }
</style>
</head>
<body>
  <main class="receipt-frame">
    <div class="top-bar">
      <span class="brand-mark">CryptoSLIP</span>
      <span class="verified-pill">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12"></polyline></svg>
        ${pillText}
      </span>
    </div>
    <h1 class="hero-title">Payment Receipt</h1>
    <p class="hero-sub">Non-custodial settlement on Base</p>
    <section class="amount-stage" aria-label="Settled amount">
      <div class="amount-caption">${amountCaption}</div>
      <div class="amount-value">${netLabel}</div>
    </section>
    <div class="meta-list">
      ${merchantRow}
      ${orderRow}
      <div class="meta-row"><span class="meta-key">Method</span><span class="meta-val">${methodLabel}</span></div>
      <div class="meta-row"><span class="meta-key">Gross amount</span><span class="meta-val">${grossLabel}</span></div>
      <div class="meta-row"><span class="meta-key">Protocol fee</span><span class="meta-val">${feeLabel}</span></div>
      <div class="meta-row"><span class="meta-key">Recipient wallet</span><span class="meta-val mono" title="${recipientFull}">${recipientShort}</span></div>
    </div>
    <div class="tear-divider"></div>
    <div class="meta-list">
      <div class="meta-row"><span class="meta-key">Slip ID</span><span class="meta-val mono">#${slipIdSafe}</span></div>
      <div class="meta-row"><span class="meta-key">Smart contract</span><span class="meta-val mono">${vaultShort}</span></div>
      <div class="meta-row"><span class="meta-key">Transaction</span><span class="meta-val mono" title="${txFull}">${txShort}</span></div>
      <div class="meta-row"><span class="meta-key">Confirmation height</span><span class="meta-val mono">#${blockNumSafe}</span></div>
      <div class="meta-row"><span class="meta-key">Settled at</span><span class="meta-val mono">${settledIso}</span></div>
      <div class="meta-row"><span class="meta-key">Builder attribution</span><span class="meta-val mono">${builderCodeSafe}</span></div>
      ${issuerRow}
    </div>
    <p class="foot-note">1:1 asset-backed smart contract settlement · Base Chain ID 8453 · Verify independently via transaction hash ${txShort}</p>
  </main>
</body>
</html>`;
}
