import { decodeEventLog, getAddress, isAddress, type Address, type Hex } from 'viem';
import { CRYPTO_SLIP_VAULT_V32_ABI, ERC20_PERMIT_EIP3009_ABI } from '../abi.js';
import {
  SlipStatus,
  VAULTS,
  assetAddress,
  tradeRouterForVault,
  type SdkAssetSymbol,
} from '../constants.js';
import type {
  PaymentMatch,
  PaymentReceiptBundleV1,
  PaymentReceiptTxReceiptLike,
  ReceiptIssuerSigner,
  ReceiptVerificationPublicClient,
  ReceiptVerifyCode,
} from '../receipts.js';

export type VerifiedPaymentMatchResult =
  | {
      ok: true;
      match: PaymentMatch & {
        grossAmount: bigint;
        feeAmount: bigint;
      };
      claimSigners: Address[];
    }
  | {
      ok: false;
      code: ReceiptVerifyCode;
    };

export interface DecodedSlipRecord {
  asset: Address;
  amount: bigint;
  createdAt: bigint;
  cancelLockedUntil: bigint;
  creator: Address;
  claimSigner: Address;
  status: number;
}

export function parseSlipRecordTuple(raw: unknown): DecodedSlipRecord | null {
  if (!Array.isArray(raw) || raw.length < 7) return null;
  const [assetRaw, amountRaw, createdAtRaw, cancelLockedUntilRaw, creatorRaw, claimSignerRaw, statusRaw] = raw;
  if (typeof assetRaw !== 'string' || !isAddress(assetRaw)) return null;
  if (typeof creatorRaw !== 'string' || !isAddress(creatorRaw)) return null;
  if (typeof claimSignerRaw !== 'string' || !isAddress(claimSignerRaw)) return null;
  try {
    const amount = BigInt(amountRaw as bigint | number | string);
    const createdAt = BigInt(createdAtRaw as bigint | number | string);
    const cancelLockedUntil = BigInt(cancelLockedUntilRaw as bigint | number | string);
    const status = Number(statusRaw);
    if (amount < 0n || createdAt < 0n || cancelLockedUntil < 0n || !Number.isInteger(status)) {
      return null;
    }
    return {
      asset: getAddress(assetRaw),
      amount,
      createdAt,
      cancelLockedUntil,
      creator: getAddress(creatorRaw),
      claimSigner: getAddress(claimSignerRaw),
      status,
    };
  } catch {
    return null;
  }
}

export function sumCanonicalOutputTransfers(params: {
  receipt: PaymentReceiptTxReceiptLike;
  tokenAddress: Address;
  expectedFrom: Address;
  expectedTo: Address;
}): bigint {
  const tokenLower = params.tokenAddress.toLowerCase();
  const fromLower = params.expectedFrom.toLowerCase();
  const toLower = params.expectedTo.toLowerCase();
  let sum = 0n;
  for (const log of params.receipt.logs) {
    if (!log || typeof log.address !== 'string' || log.address.toLowerCase() !== tokenLower) continue;
    if (!Array.isArray(log.topics) || log.topics.length === 0 || typeof log.data !== 'string') continue;
    try {
      const decoded = decodeEventLog({
        abi: ERC20_PERMIT_EIP3009_ABI,
        data: log.data,
        topics: log.topics as [Hex, ...Hex[]],
      });
      if (
        decoded.eventName === 'Transfer' &&
        decoded.args.from.toLowerCase() === fromLower &&
        decoded.args.to.toLowerCase() === toLower
      ) {
        const val = BigInt(decoded.args.value);
        if (val > 0n) sum += val;
      }
    } catch {
      // Ignore unrelated logs on token contract
    }
  }
  return sum;
}

/**
 * Verifies A4 rules 1, 2, and payer binding for a candidate `PaymentMatch` against on-chain
 * `slips(id)` records and canonical ERC-20 `Transfer` logs.
 *
 * Shared internally by `verifyPaymentReceiptOnChain`, `issueVerifiedPaymentReceipt`, and
 * `createCryptoSlipTollbooth` (Paths A, B, and C).
 */
export async function verifyPaymentMatchOnChain(params: {
  publicClient: ReceiptVerificationPublicClient;
  receipt: PaymentReceiptTxReceiptLike;
  match: PaymentMatch;
  asset: SdkAssetSymbol;
  recipient: Address;
  expectedPayer?: Address;
}): Promise<VerifiedPaymentMatchResult> {
  const { publicClient, receipt, match, asset, recipient, expectedPayer } = params;
  const expectedTokenAddr = assetAddress(asset);
  const expectedTokenLower = expectedTokenAddr.toLowerCase();
  const expectedPayerLower = expectedPayer ? getAddress(expectedPayer).toLowerCase() : undefined;

  if (match.settlementType === 'direct_transfer') {
    const payer = match.payer ? getAddress(match.payer) : undefined;
    if (expectedPayerLower && (!payer || payer.toLowerCase() !== expectedPayerLower)) {
      return { ok: false, code: 'PAYER_MISMATCH' };
    }
    return {
      ok: true,
      match: {
        ...match,
        grossAmount: match.grossAmount ?? match.netAmount,
        feeAmount: match.feeAmount ?? 0n,
        ...(payer ? { payer } : {}),
      },
      claimSigners: payer ? [payer] : [],
    };
  }

  // Vault or TradeRouter settlement: read every required slips(id) record on the canonical vault
  if (typeof publicClient.readContract !== 'function') {
    return { ok: false, code: 'CLIENT_INCOMPLETE' };
  }
  const canonicalVault = VAULTS[match.vault].address;
  const slipRecords: DecodedSlipRecord[] = [];
  for (const idStr of match.needsSlipRecord) {
    let rawTuple: unknown;
    try {
      rawTuple = await publicClient.readContract({
        address: canonicalVault,
        abi: CRYPTO_SLIP_VAULT_V32_ABI,
        functionName: 'slips',
        args: [BigInt(idStr)],
      });
    } catch {
      return { ok: false, code: 'ASSET_UNVERIFIABLE' };
    }
    const parsed = parseSlipRecordTuple(rawTuple);
    if (!parsed) {
      return { ok: false, code: 'ASSET_UNVERIFIABLE' };
    }
    slipRecords.push(parsed);
  }

  if (slipRecords.length === 0) {
    return { ok: false, code: 'ASSET_UNVERIFIABLE' };
  }

  let resolvedGross: bigint;
  let resolvedFee: bigint;
  let claimSigners: Address[];

  if (match.settlementType === 'claim') {
    const s = slipRecords[0]!;
    if (s.asset.toLowerCase() !== expectedTokenLower || s.status !== SlipStatus.CASHED) {
      return { ok: false, code: 'ASSET_UNVERIFIABLE' };
    }
    if (s.amount < match.netAmount) {
      return { ok: false, code: 'ASSET_UNVERIFIABLE' };
    }
    resolvedGross = s.amount;
    resolvedFee = s.amount - match.netAmount;
    claimSigners = [s.claimSigner];
  } else if (match.settlementType === 'split_pay') {
    const s = slipRecords[0]!;
    if (
      s.asset.toLowerCase() !== expectedTokenLower ||
      (s.status !== SlipStatus.CASHED && s.status !== SlipStatus.SPLIT)
    ) {
      return { ok: false, code: 'ASSET_UNVERIFIABLE' };
    }
    resolvedGross = match.grossAmount ?? match.netAmount;
    resolvedFee = match.feeAmount ?? 0n;
    claimSigners = [s.claimSigner];
  } else if (match.settlementType === 'combine_pay') {
    for (const s of slipRecords) {
      if (s.asset.toLowerCase() !== expectedTokenLower || s.status !== SlipStatus.CASHED) {
        return { ok: false, code: 'ASSET_UNVERIFIABLE' };
      }
    }
    resolvedGross = match.grossAmount ?? match.netAmount;
    resolvedFee = match.feeAmount ?? 0n;
    claimSigners = slipRecords.map((s) => s.claimSigner);
  } else {
    // swap_pay: input slip asset MUST equal event.inAsset (NOT expectedAsset, since inAsset !== outAsset!)
    const s = slipRecords[0]!;
    const expectedInLower = match.expectedInputAsset?.toLowerCase();
    if (
      !expectedInLower ||
      s.asset.toLowerCase() !== expectedInLower ||
      (s.status !== SlipStatus.CASHED && s.status !== SlipStatus.SPLIT)
    ) {
      return { ok: false, code: 'ASSET_UNVERIFIABLE' };
    }
    resolvedGross = match.grossAmount ?? match.netAmount;
    resolvedFee = match.feeAmount ?? 0n;
    claimSigners = [s.claimSigner];
  }

  // A4 rule 2: verify canonical ERC-20 Transfer from vault (or trade router for swap_pay) to recipient
  if (asset !== 'ETH') {
    const expectedFrom =
      match.settlementType === 'swap_pay' ? tradeRouterForVault(match.vault) : canonicalVault;
    const transferred = sumCanonicalOutputTransfers({
      receipt,
      tokenAddress: expectedTokenAddr,
      expectedFrom,
      expectedTo: recipient,
    });
    if (transferred < match.netAmount) {
      return { ok: false, code: 'TRANSFER_MISSING' };
    }
  }

  if (expectedPayerLower) {
    const matchedPayer = claimSigners.find((addr) => addr.toLowerCase() === expectedPayerLower);
    if (!matchedPayer) {
      return { ok: false, code: 'PAYER_MISMATCH' };
    }
    return {
      ok: true,
      match: {
        ...match,
        grossAmount: resolvedGross,
        feeAmount: resolvedFee,
        payer: matchedPayer,
      },
      claimSigners,
    };
  }

  return {
    ok: true,
    match: {
      ...match,
      grossAmount: resolvedGross,
      feeAmount: resolvedFee,
      ...(claimSigners[0] ? { payer: claimSigners[0] } : {}),
    },
    claimSigners,
  };
}

/**
 * Internal A10 helper: builds (and optionally signs) a `PaymentReceiptBundleV1` directly from an
 * already chain-verified `PaymentMatch` and confirmed block metadata, avoiding duplicate RPC reads
 * inside `createCryptoSlipTollbooth` without exposing `preloaded` on the public API.
 */
export async function issueReceiptFromVerifiedMatch(params: {
  createBundle: (input: {
    vault: 'v33' | 'v32';
    slipId: string;
    txHash: Hex;
    blockNumber: number;
    blockTimestamp: number;
    settlementType: PaymentMatch['settlementType'];
    asset: SdkAssetSymbol;
    grossAmount: bigint;
    feeAmount: bigint;
    netAmount: bigint;
    recipient: Address;
    merchantLabel?: string;
    orderId?: string;
    orderDigest?: Hex;
    issuedAt?: string;
    signer?: ReceiptIssuerSigner;
  }) => Promise<PaymentReceiptBundleV1>;
  match: PaymentMatch & { grossAmount: bigint; feeAmount: bigint };
  txHash: Hex;
  blockNumber: number;
  blockTimestamp: number;
  asset: SdkAssetSymbol;
  recipient: Address;
  merchantLabel?: string;
  orderId?: string;
  orderDigest?: Hex;
  issuedAt?: string;
  signer?: ReceiptIssuerSigner;
}): Promise<{ bundle: PaymentReceiptBundleV1; paymentKey: string }> {
  const canonicalSlipId =
    params.match.settlementType === 'direct_transfer' ? '0' : (params.match.slipIds[0] ?? '0');
  const bundle = await params.createBundle({
    vault: params.match.vault,
    slipId: canonicalSlipId,
    txHash: params.txHash.toLowerCase() as Hex,
    blockNumber: params.blockNumber,
    blockTimestamp: params.blockTimestamp,
    settlementType: params.match.settlementType,
    asset: params.asset,
    grossAmount: params.match.grossAmount,
    feeAmount: params.match.feeAmount,
    netAmount: params.match.netAmount,
    recipient: getAddress(params.recipient),
    merchantLabel: params.merchantLabel,
    orderId: params.orderId,
    orderDigest: params.orderDigest,
    issuedAt: params.issuedAt,
    signer: params.signer,
  });
  return { bundle, paymentKey: params.match.paymentKey };
}
