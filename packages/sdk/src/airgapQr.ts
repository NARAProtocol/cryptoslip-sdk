import { createHash } from 'node:crypto';
import { hmac } from '@noble/hashes/hmac';
import { sha256 } from '@noble/hashes/sha256';
import {
  encodeFunctionData,
  getAddress,
  hexToBytes,
  recoverAddress,
  stringToBytes,
  type Address,
  type Hex,
} from 'viem';
import { privateKeyToAddress } from 'viem/accounts';
import { CRYPTO_SLIP_VAULT_V32_ABI } from './abi.js';
import {
  BASE_CHAIN_ID,
  CBBTC_BASE_ADDRESS,
  ISSUE_VAULT,
  NARA_BASE_ADDRESS,
  USDC_BASE_ADDRESS,
  ZERO_ADDRESS,
  isV32ProtocolVault,
  vaultAddress,
  type VaultTag,
} from './constants.js';
import {
  crc16CcittFalse,
  decodeCompactPacket,
  packEip2098Signature,
  reconstructCompactPacketCall,
  unpackEip2098Signature,
} from './compactPacket.js';
import { parseSignedEscapePacket } from './escape.js';
import {
  buildCashPermitTypedData,
  buildSplitPermitTypedData,
  signCashPermit,
  signSplitPermit,
} from './permits.js';
import {
  CRYPTO_SLIP_PQ_VAULT_V1_ABI,
  ZERO_BYTES32,
  computePqSpendDigest,
  deriveWotsPublicRoot,
  encodePqSpendCalldata,
  signWotsSpend,
  verifyWotsSignature,
} from './pq.js';

export const AIRGAP_REQ_PREFIX = 'CSREQ1:' as const;
export const AIRGAP_RES_PREFIX = 'CSRES1:' as const;
export const AIRGAP_RES_PAGE_PREFIX = 'CSRES1P:' as const;
export const WATCH_ONLY_PREFIX = 'CSWATCH1:' as const;

export const MAX_UINT256 = (1n << 256n) - 1n;
export const MAX_UINT48 = (1n << 48n) - 1n;
export const MAX_UINT32 = 0xffff_ffffn;
export const MAX_UVARINT_BYTES = 37;

export const COLD_RESERVE_ECDSA_DOMAIN = 'CryptoSLIP/cold-reserve-ecdsa/v1' as const;
export const COLD_RESERVE_WOTS_SK_DOMAIN = 'CryptoSLIP/cold-reserve-wots-sk/v1' as const;
export const COLD_RESERVE_WOTS_PUB_DOMAIN = 'CryptoSLIP/cold-reserve-wots-pub/v1' as const;

const SECP256K1_ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const B64URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

export type AirgapVaultCodeName = VaultTag | 'pq_v1' | 'custom';
export type AirgapOperationMode = 'v32_cash' | 'v32_split' | 'pq_spend';
export type WatchOnlyKind = 'ecdsa' | 'pq' | 'dual';

const VAULT_NAME_TO_CODE: Readonly<Record<AirgapVaultCodeName, number>> = {
  v33: 0,
  v32: 1,
  v3: 2,
  v2: 3,
  pq_v1: 4,
  custom: 0xff,
};

const CODE_TO_VAULT_NAME = new Map<number, AirgapVaultCodeName>([
  [0, 'v33'],
  [1, 'v32'],
  [2, 'v3'],
  [3, 'v2'],
  [4, 'pq_v1'],
  [0xff, 'custom'],
]);

const MODE_TO_CODE: Readonly<Record<AirgapOperationMode, number>> = {
  v32_cash: 0,
  v32_split: 1,
  pq_spend: 2,
};

const CODE_TO_MODE: readonly AirgapOperationMode[] = ['v32_cash', 'v32_split', 'pq_spend'];

const WATCH_KIND_TO_CODE: Readonly<Record<WatchOnlyKind, number>> = {
  ecdsa: 0,
  pq: 1,
  dual: 2,
};

const CODE_TO_WATCH_KIND: readonly WatchOnlyKind[] = ['ecdsa', 'pq', 'dual'];

// Flags shared by CSREQ1 / CSRES1
const FLAG_CUSTOM_CHAIN = 0x01;
const FLAG_CUSTOM_VAULT = 0x02;
const FLAG_DOMAIN_V2 = 0x04;
const FLAG_PINNED_RELAYER = 0x08;
const FLAG_SOURCE_INDEX = 0x10;
const FLAG_CHANGE_INDEX = 0x20;
const FLAG_EXPECTED_SIGNER = 0x40;
const FLAG_CUSTOM_CHANGE_RECEIVER = 0x80;

// CSRES1-specific semantic reuse on high bits
const RES_FLAG_CHANGE_INDEX = 0x10;
const RES_FLAG_CUSTOM_CHANGE_RECEIVER = 0x20;
const RES_FLAG_CHANGE_PQ_ROOT = 0x40;

// CSWATCH1 flags
const WATCH_FLAG_CUSTOM_CHAIN = 0x01;
const WATCH_FLAG_CUSTOM_ECDSA_VAULT = 0x02;
const WATCH_FLAG_PQ_VAULT = 0x04;

// Canonical asset codes
const ASSET_ETH_CODE = 0;
const ASSET_USDC_CODE = 1;
const ASSET_CBBTC_CODE = 2;
const ASSET_NARA_CODE = 3;
const ASSET_CUSTOM_CODE = 0xff;

export interface AirgapAssetDescriptor {
  readonly code: number;
  readonly symbol: string;
  readonly address: Address;
  readonly decimals: number;
}

export interface DecodedAirgapRequest {
  readonly version: 1;
  readonly mode: AirgapOperationMode;
  readonly vault: AirgapVaultCodeName;
  readonly vaultAddress: Address;
  readonly chainId: number;
  readonly domainVersion: '2' | '3';
  readonly slipId: bigint;
  readonly asset: AirgapAssetDescriptor;
  readonly slipAmount: bigint;
  readonly nonce: bigint;
  readonly recipient: Address;
  readonly payoutAmount?: bigint;
  readonly relayerFee: bigint;
  readonly relayer: Address;
  readonly deadline: bigint;
  readonly sourceIndexHint?: number;
  readonly changeIndex?: number;
  readonly changeReceiver?: Address;
  readonly expectedClaimSigner?: Address;
  readonly expectedPqRoot?: Hex;
  readonly crc16: number;
}

export interface EncodeAirgapRequestInput {
  readonly mode: AirgapOperationMode;
  readonly vault?: AirgapVaultCodeName;
  readonly vaultAddress?: Address | string;
  readonly chainId?: number;
  readonly domainVersion?: '2' | '3';
  readonly slipId: bigint | number | string;
  readonly asset?: 'ETH' | 'USDC' | 'cbBTC' | 'BTC' | 'NARA' | Address | string;
  readonly assetDecimals?: number;
  readonly slipAmount: bigint | number | string;
  readonly nonce?: bigint | number | string;
  readonly recipient: Address | string;
  readonly payoutAmount?: bigint | number | string;
  readonly relayerFee?: bigint | number | string;
  readonly relayer?: Address | string;
  readonly deadline?: bigint | number | string;
  readonly sourceIndexHint?: number;
  readonly changeIndex?: number;
  readonly changeReceiver?: Address | string;
  readonly expectedClaimSigner?: Address | string;
  readonly expectedPqRoot?: Hex | string;
}

export interface DecodedAirgapResponse {
  readonly version: 1;
  readonly mode: AirgapOperationMode;
  readonly vault: AirgapVaultCodeName;
  readonly vaultAddress: Address;
  readonly chainId: number;
  readonly domainVersion: '2' | '3';
  readonly slipId: bigint;
  readonly recipient: Address;
  readonly relayer: Address;
  readonly deadline: bigint;
  readonly paymentAmount?: bigint;
  readonly changeReceiver?: Address;
  readonly newChangeSigner?: Address;
  readonly changeIndex?: number;
  readonly sig2098?: Hex;
  readonly sig65?: Hex;
  readonly payoutAmount?: bigint;
  readonly relayerFee?: bigint;
  readonly changePqRoot?: Hex;
  readonly pubSeed?: Hex;
  readonly wotsSignature?: readonly Hex[];
  readonly crc16: number;
}

export interface EncodeAirgapResponseInput {
  readonly mode: AirgapOperationMode;
  readonly vault?: AirgapVaultCodeName;
  readonly vaultAddress?: Address | string;
  readonly chainId?: number;
  readonly domainVersion?: '2' | '3';
  readonly slipId: bigint | number | string;
  readonly recipient: Address | string;
  readonly relayer?: Address | string;
  readonly deadline: bigint | number | string;
  readonly paymentAmount?: bigint | number | string;
  readonly changeReceiver?: Address | string;
  readonly newChangeSigner?: Address | string;
  readonly changeIndex?: number;
  readonly sig65?: Hex | string;
  readonly payoutAmount?: bigint | number | string;
  readonly relayerFee?: bigint | number | string;
  readonly changePqRoot?: Hex | string;
  readonly pubSeed?: Hex | string;
  readonly wotsSignature?: readonly (Hex | string)[];
}

export interface ColdReserveEcdsaChild {
  readonly index: number;
  readonly privateKey: Hex;
  readonly address: Address;
  readonly vaultAddress: Address;
  readonly chainId: number;
}

export interface ColdReserveWotsChild {
  readonly index: number;
  readonly scheme: 'WOTS+-keccak256-w16-L67';
  readonly masterSeed: Hex;
  readonly pubSeed: Hex;
  readonly pqRoot: Hex;
  readonly vaultAddress: Address;
  readonly chainId: number;
}

export interface WatchOnlyDiscoveryPayload {
  readonly version: 1;
  readonly kind: WatchOnlyKind;
  readonly vault: AirgapVaultCodeName;
  readonly chainId: number;
  readonly ecdsaVaultAddress?: Address;
  readonly pqVaultAddress?: Address;
  readonly startIndex: number;
  readonly ecdsaAddresses: readonly Address[];
  readonly pqRoots: readonly Hex[];
  readonly crc16: number;
}

export interface OfflineSignAirgapResult {
  readonly qrText: string;
  readonly frames: readonly string[];
  readonly format: 'CS1' | 'CSRES1' | 'CSRES1P';
  readonly mode: AirgapOperationMode;
  readonly sourceIndex?: number;
  readonly changeIndex?: number;
  readonly signerAddress?: Address;
  readonly pqRoot?: Hex;
  readonly newChangeSigner?: Address;
  readonly changePqRoot?: Hex;
  readonly digest: Hex;
  readonly calldata: Hex;
  readonly to: Address;
}

export interface ReconstructedAirgapApprovalCall {
  readonly format: 'CS1' | 'CSRES1' | 'CSRES1P' | 'cryptoslip-signed-escape-v1';
  readonly mode: AirgapOperationMode | 'carrier-split' | 'l1-force' | 'refund';
  readonly vault: AirgapVaultCodeName;
  readonly to: Address;
  readonly calldata: Hex;
  readonly value: bigint;
  readonly chainId: number;
  readonly slipId: bigint;
  readonly recipient?: Address;
  readonly relayer: Address;
  readonly deadline: bigint;
  readonly digest?: Hex;
  readonly recoveredClaimSigner?: Address;
  readonly verifiedPqRoot?: Hex;
  readonly paymentAmount?: bigint;
  readonly payoutAmount?: bigint;
  readonly relayerFee?: bigint;
  readonly changeReceiver?: Address;
  readonly newChangeSigner?: Address;
  readonly changeIndex?: number;
  readonly changePqRoot?: Hex;
  readonly relayEndpoint?: '/api/relay/cash' | '/api/relay/split';
  readonly relayBody?: Record<string, unknown>;
}

// ============================================================================
// Pure BigInt Binary & Base64url Helpers (Safeguard #1)
// ============================================================================

function parseUint256BigInt(val: bigint | number | string, label: string): bigint {
  let big: bigint;
  if (typeof val === 'bigint') {
    big = val;
  } else if (typeof val === 'number') {
    if (!Number.isSafeInteger(val) || val < 0) {
      throw new Error(`${label} must be a non-negative integer.`);
    }
    big = BigInt(val);
  } else {
    const clean = String(val ?? '').trim();
    if (!/^(?:0|[1-9]\d*|0x[0-9a-fA-F]+)$/.test(clean)) {
      throw new Error(`${label} must be a valid non-negative integer.`);
    }
    big = BigInt(clean);
  }
  if (big < 0n || big > MAX_UINT256) {
    throw new Error(`${label} is out of uint256 range.`);
  }
  return big;
}

/** Encodes a uint256 bigint as canonical LEB128 uvarint using strictly BigInt arithmetic. */
export function encodeUvarint(val: bigint | number | string, label = 'uvarint'): Uint8Array {
  let v = parseUint256BigInt(val, label);
  const out: number[] = [];
  do {
    let byte = Number(v & 0x7fn);
    v >>= 7n;
    if (v > 0n) byte |= 0x80;
    out.push(byte);
  } while (v > 0n);
  return Uint8Array.from(out);
}

/** Decodes canonical LEB128 uvarint into uint256 bigint (rejects trailing zeros and >256-bit overflow). */
export function decodeUvarint(
  bytes: Uint8Array,
  offset: number,
  label = 'uvarint',
): { value: bigint; nextOffset: number } {
  let value = 0n;
  for (let i = 0; i < MAX_UVARINT_BYTES; i++) {
    const pos = offset + i;
    if (pos >= bytes.length) {
      throw new Error(`Truncated ${label} in binary payload.`);
    }
    const b = bytes[pos]!;
    if (i === MAX_UVARINT_BYTES - 1) {
      if ((b & 0x80) !== 0) {
        throw new Error(`${label} exceeds maximum uint256 LEB128 length.`);
      }
      if ((b & 0xf0) !== 0) {
        throw new Error(`${label} overflows uint256 bit width.`);
      }
    }
    if (i > 0 && (b & 0x80) === 0 && b === 0) {
      throw new Error(`Non-canonical trailing zero byte in ${label}.`);
    }
    value |= BigInt(b & 0x7f) << BigInt(i * 7);
    if ((b & 0x80) === 0) {
      return { value, nextOffset: pos + 1 };
    }
  }
  throw new Error(`${label} exceeded max uvarint bytes.`);
}

function encodeU16BE(n: number, label: string): Uint8Array {
  if (!Number.isInteger(n) || n < 0 || n > 0xffff) {
    throw new Error(`${label} must fit within uint16 (0..65535).`);
  }
  return Uint8Array.from([(n >>> 8) & 0xff, n & 0xff]);
}

function readU16BE(bytes: Uint8Array, offset: number, label: string): number {
  if (offset + 2 > bytes.length) throw new Error(`Truncated ${label}.`);
  return ((bytes[offset]! << 8) | bytes[offset + 1]!) >>> 0;
}

function encodeU32BE(val: bigint | number, label: string): Uint8Array {
  const v = parseUint256BigInt(val, label);
  if (v > MAX_UINT32) throw new Error(`${label} exceeds uint32.`);
  return Uint8Array.from([
    Number((v >> 24n) & 0xffn),
    Number((v >> 16n) & 0xffn),
    Number((v >> 8n) & 0xffn),
    Number(v & 0xffn),
  ]);
}

function readU32BE(bytes: Uint8Array, offset: number, label: string): bigint {
  if (offset + 4 > bytes.length) throw new Error(`Truncated ${label}.`);
  return (
    (BigInt(bytes[offset]!) << 24n) |
    (BigInt(bytes[offset + 1]!) << 16n) |
    (BigInt(bytes[offset + 2]!) << 8n) |
    BigInt(bytes[offset + 3]!)
  );
}

function encodeU48BE(val: bigint | number | string, label: string): Uint8Array {
  const v = parseUint256BigInt(val, label);
  if (v > MAX_UINT48) throw new Error(`${label} exceeds uint48.`);
  return Uint8Array.from([
    Number((v >> 40n) & 0xffn),
    Number((v >> 32n) & 0xffn),
    Number((v >> 24n) & 0xffn),
    Number((v >> 16n) & 0xffn),
    Number((v >> 8n) & 0xffn),
    Number(v & 0xffn),
  ]);
}

function readU48BE(bytes: Uint8Array, offset: number, label: string): bigint {
  if (offset + 6 > bytes.length) throw new Error(`Truncated ${label}.`);
  return (
    (BigInt(bytes[offset]!) << 40n) |
    (BigInt(bytes[offset + 1]!) << 32n) |
    (BigInt(bytes[offset + 2]!) << 24n) |
    (BigInt(bytes[offset + 3]!) << 16n) |
    (BigInt(bytes[offset + 4]!) << 8n) |
    BigInt(bytes[offset + 5]!)
  );
}

function addrToBytes20(addr: Address | string, label: string): Uint8Array {
  try {
    const normalized = getAddress(addr);
    return hexToBytes(normalized);
  } catch {
    throw new Error(`Invalid EVM address for ${label}.`);
  }
}

function bytesToAddress(slice: Uint8Array): Address {
  if (slice.length !== 20) throw new Error('Expected 20 address bytes.');
  let hex = '0x';
  for (let i = 0; i < 20; i++) hex += slice[i]!.toString(16).padStart(2, '0');
  return getAddress(hex);
}

function hex32ToBytesStrict(hex: Hex | string, label: string): Uint8Array {
  const clean = (hex || '').trim().replace(/^0x/i, '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) {
    throw new Error(`${label} must be a 32-byte hex value.`);
  }
  return hexToBytes(`0x${clean}` as Hex);
}

function bytes32ToHex(slice: Uint8Array): Hex {
  if (slice.length !== 32) throw new Error('Expected 32 bytes.');
  let hex = '0x';
  for (let i = 0; i < 32; i++) hex += slice[i]!.toString(16).padStart(2, '0');
  return hex as Hex;
}

function parseNonZeroSeedBytes(raw: Hex | Uint8Array | string, label = 'masterSeed'): Uint8Array {
  if (raw instanceof Uint8Array) {
    if (raw.length !== 32) throw new Error(`${label} must be 32 bytes.`);
    if (!raw.some((b) => b !== 0)) throw new Error(`${label} cannot be all zeros.`);
    return raw.slice();
  }
  const clean = String(raw || '').trim().replace(/^0x/i, '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) {
    throw new Error(`${label} must be 32 bytes (64 hex chars).`);
  }
  const b = hexToBytes(`0x${clean}` as Hex);
  if (!b.some((v) => v !== 0)) {
    b.fill(0);
    throw new Error(`${label} cannot be all zeros.`);
  }
  return b;
}

function concatUint8(chunks: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

function encodeBase64UrlNoPad(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i]!;
    const b1 = i + 1 < bytes.length ? bytes[i + 1]! : 0;
    const b2 = i + 2 < bytes.length ? bytes[i + 2]! : 0;
    out += B64URL_ALPHABET[b0 >> 2]!;
    out += B64URL_ALPHABET[((b0 & 3) << 4) | (b1 >> 4)]!;
    if (i + 1 < bytes.length) out += B64URL_ALPHABET[((b1 & 15) << 2) | (b2 >> 6)]!;
    if (i + 2 < bytes.length) out += B64URL_ALPHABET[b2 & 63]!;
  }
  return out;
}

function decodeBase64UrlNoPad(body: string, label: string): Uint8Array {
  const clean = body.trim().replace(/\s+/g, '');
  if (!clean || !/^[A-Za-z0-9_-]+$/.test(clean) || clean.length % 4 === 1) {
    throw new Error(`${label} contains invalid Base64url encoding.`);
  }
  const std = clean.replace(/-/g, '+').replace(/_/g, '/');
  const padded = std.length % 4 === 0 ? std : std + '='.repeat(4 - (std.length % 4));
  const raw = new Uint8Array(Buffer.from(padded, 'base64'));
  if (encodeBase64UrlNoPad(raw) !== clean) {
    throw new Error(`${label} has non-canonical Base64url trailing bits.`);
  }
  return raw;
}

function appendCrc16AndEncode(prefix: string, bodyWithoutCrc: Uint8Array): string {
  const out = new Uint8Array(bodyWithoutCrc.length + 2);
  out.set(bodyWithoutCrc, 0);
  const crc = crc16CcittFalse(bodyWithoutCrc, bodyWithoutCrc.length);
  out[bodyWithoutCrc.length] = (crc >> 8) & 0xff;
  out[bodyWithoutCrc.length + 1] = crc & 0xff;
  return `${prefix}${encodeBase64UrlNoPad(out)}`;
}

function decodeCrc16Payload(raw: string, prefix: string, label: string): { bytes: Uint8Array; crc16: number } {
  const trimmed = String(raw || '').trim();
  if (!trimmed.toUpperCase().startsWith(prefix)) {
    throw new Error(`${label} must start with "${prefix}".`);
  }
  const full = decodeBase64UrlNoPad(trimmed.slice(prefix.length), label);
  if (full.length < 5) {
    throw new Error(`${label} is too short.`);
  }
  const expected = crc16CcittFalse(full, full.length - 2);
  const actual = ((full[full.length - 2]! << 8) | full[full.length - 1]!) >>> 0;
  if (expected !== actual) {
    throw new Error(`${label} CRC-16 checksum mismatch.`);
  }
  return { bytes: full.subarray(0, full.length - 2), crc16: actual };
}

function resolveVaultConfig(
  mode: AirgapOperationMode,
  vaultInput?: AirgapVaultCodeName,
  customVaultAddress?: Address | string,
  domainVersionInput?: '2' | '3',
): {
  vault: AirgapVaultCodeName;
  vaultCode: number;
  vaultAddress: Address;
  isCustomVault: boolean;
  domainVersion: '2' | '3';
} {
  const defaultVault: AirgapVaultCodeName = mode === 'pq_spend' ? 'pq_v1' : ISSUE_VAULT;
  const vault = vaultInput ?? defaultVault;
  const vaultCode = VAULT_NAME_TO_CODE[vault];
  if (vaultCode === undefined) {
    throw new Error(`Unsupported air-gap vault tag: ${String(vault)}.`);
  }

  if (vault === 'pq_v1' || vault === 'custom') {
    if (!customVaultAddress) {
      throw new Error(`vaultAddress is required when vault is "${vault}".`);
    }
    const addr = getAddress(customVaultAddress);
    if (addr === ZERO_ADDRESS) {
      throw new Error('vaultAddress cannot be zero address.');
    }
    return {
      vault,
      vaultCode,
      vaultAddress: addr,
      isCustomVault: true,
      domainVersion: domainVersionInput ?? '3',
    };
  }

  const canonical = vaultAddress(vault);
  const effectiveAddr = customVaultAddress ? getAddress(customVaultAddress) : canonical;
  if (effectiveAddr === ZERO_ADDRESS) {
    throw new Error('vaultAddress cannot be zero address.');
  }
  const isCustomVault = effectiveAddr.toLowerCase() !== canonical.toLowerCase();
  const defaultDomain = vault === 'v2' ? '2' : '3';
  return {
    vault,
    vaultCode,
    vaultAddress: effectiveAddr,
    isCustomVault,
    domainVersion: domainVersionInput ?? defaultDomain,
  };
}

function resolveAirgapAsset(
  assetInput?: 'ETH' | 'USDC' | 'cbBTC' | 'BTC' | 'NARA' | Address | string,
  explicitDecimals?: number,
): AirgapAssetDescriptor {
  if (!assetInput) {
    return { code: ASSET_USDC_CODE, symbol: 'USDC', address: USDC_BASE_ADDRESS, decimals: 6 };
  }
  const raw = String(assetInput).trim();
  const upper = raw.toUpperCase();
  if (upper === 'ETH' || raw.toLowerCase() === ZERO_ADDRESS.toLowerCase()) {
    return { code: ASSET_ETH_CODE, symbol: 'ETH', address: ZERO_ADDRESS, decimals: 18 };
  }
  if (upper === 'USDC' || raw.toLowerCase() === USDC_BASE_ADDRESS.toLowerCase()) {
    return { code: ASSET_USDC_CODE, symbol: 'USDC', address: USDC_BASE_ADDRESS, decimals: 6 };
  }
  if (upper === 'CBBTC' || upper === 'BTC' || raw.toLowerCase() === CBBTC_BASE_ADDRESS.toLowerCase()) {
    return { code: ASSET_CBBTC_CODE, symbol: 'cbBTC', address: CBBTC_BASE_ADDRESS, decimals: 8 };
  }
  if (upper === 'NARA' || raw.toLowerCase() === NARA_BASE_ADDRESS.toLowerCase()) {
    return { code: ASSET_NARA_CODE, symbol: 'NARA', address: NARA_BASE_ADDRESS, decimals: 18 };
  }
  if (/^0x[0-9a-fA-F]{40}$/.test(raw)) {
    const decimals = explicitDecimals ?? 18;
    if (!Number.isInteger(decimals) || decimals < 0 || decimals > 36) {
      throw new Error('Custom asset decimals must be 0..36.');
    }
    return { code: ASSET_CUSTOM_CODE, symbol: 'TOKEN', address: getAddress(raw), decimals };
  }
  throw new Error(`Unsupported air-gap asset: ${raw}`);
}

// ============================================================================
// Deterministic Cold-Reserve Key Derivation (Safeguard #2)
// ============================================================================

/**
 * Deterministically derives child ECDSA secp256k1 private key & address from a 32-byte cold-reserve
 * master seed and monotonic `index` (domain-separated from `keptSlipRecovery.ts` keys).
 */
export function deriveColdReserveEcdsaChild(params: {
  readonly masterSeed: Hex | Uint8Array | string;
  readonly vaultAddress: Address | string;
  readonly index: number;
  readonly chainId?: number;
}): ColdReserveEcdsaChild {
  if (!Number.isInteger(params.index) || params.index < 0 || params.index > 0xffff_ffff) {
    throw new Error('Cold-reserve child index must be an integer in 0..4294967295.');
  }
  const chainId = params.chainId ?? BASE_CHAIN_ID;
  const vault = getAddress(params.vaultAddress);
  if (vault === ZERO_ADDRESS) throw new Error('vaultAddress cannot be zero.');
  const seed = parseNonZeroSeedBytes(params.masterSeed);
  const prefixBytes = concatUint8([
    stringToBytes(COLD_RESERVE_ECDSA_DOMAIN),
    encodeU32BE(chainId, 'chainId'),
    addrToBytes20(vault, 'vaultAddress'),
    encodeU32BE(params.index, 'index'),
  ]);
  const msg = new Uint8Array(prefixBytes.length + 1);
  msg.set(prefixBytes, 0);

  try {
    for (let counter = 0; counter < 256; counter++) {
      msg[prefixBytes.length] = counter;
      const digest = hmac(sha256, seed, msg);
      try {
        let hex = '0x';
        for (let i = 0; i < 32; i++) hex += digest[i]!.toString(16).padStart(2, '0');
        const scalar = BigInt(hex);
        if (scalar > 0n && scalar < SECP256K1_ORDER) {
          const pk = hex as Hex;
          return {
            index: params.index,
            privateKey: pk,
            address: privateKeyToAddress(pk),
            vaultAddress: vault,
            chainId,
          };
        }
      } finally {
        digest.fill(0);
      }
    }
    throw new Error('Failed to derive valid secp256k1 cold-reserve child key.');
  } finally {
    seed.fill(0);
    msg.fill(0);
  }
}

/**
 * Deterministically derives child WOTS+ (`w=16, L=67`) masterSeed, pubSeed, and pqRoot from
 * a 32-byte cold-reserve seed and monotonic `index`.
 */
export function deriveColdReserveWotsChild(params: {
  readonly masterSeed: Hex | Uint8Array | string;
  readonly vaultAddress: Address | string;
  readonly index: number;
  readonly chainId?: number;
}): ColdReserveWotsChild {
  if (!Number.isInteger(params.index) || params.index < 0 || params.index > 0xffff_ffff) {
    throw new Error('WOTS+ child index must be an integer in 0..4294967295.');
  }
  const chainId = params.chainId ?? BASE_CHAIN_ID;
  const vault = getAddress(params.vaultAddress);
  if (vault === ZERO_ADDRESS) throw new Error('PQ vault address cannot be zero.');
  const seed = parseNonZeroSeedBytes(params.masterSeed);
  const suffix = concatUint8([
    encodeU32BE(chainId, 'chainId'),
    addrToBytes20(vault, 'vaultAddress'),
    encodeU32BE(params.index, 'index'),
  ]);
  const skMsg = concatUint8([stringToBytes(COLD_RESERVE_WOTS_SK_DOMAIN), suffix]);
  const pubMsg = concatUint8([stringToBytes(COLD_RESERVE_WOTS_PUB_DOMAIN), suffix]);
  const skBytes = hmac(sha256, seed, skMsg);
  const pubBytes = hmac(sha256, seed, pubMsg);

  try {
    const childSeedHex = bytes32ToHex(skBytes);
    const childPubHex = bytes32ToHex(pubBytes);
    const pqRoot = deriveWotsPublicRoot(childSeedHex, childPubHex);
    return {
      index: params.index,
      scheme: 'WOTS+-keccak256-w16-L67',
      masterSeed: childSeedHex,
      pubSeed: childPubHex,
      pqRoot,
      vaultAddress: vault,
      chainId,
    };
  } finally {
    seed.fill(0);
    skBytes.fill(0);
    pubBytes.fill(0);
  }
}

// ============================================================================
// CSREQ1: Unsigned Air-Gap Request QR Codec (Zero Secrets)
// ============================================================================

export function encodeAirgapRequestQr(input: EncodeAirgapRequestInput): string {
  const modeCode = MODE_TO_CODE[input.mode];
  if (modeCode === undefined) {
    throw new Error(`Unsupported air-gap request mode: ${String(input.mode)}.`);
  }
  if (input.mode === 'pq_spend' && input.vault && input.vault !== 'pq_v1' && input.vault !== 'custom') {
    throw new Error('pq_spend request requires vault="pq_v1" or "custom".');
  }
  if (input.mode !== 'pq_spend' && input.vault === 'pq_v1') {
    throw new Error('pq_v1 vault can only be used with mode="pq_spend".');
  }

  const chainId = input.chainId ?? BASE_CHAIN_ID;
  if (!Number.isInteger(chainId) || chainId <= 0 || chainId > 0xffff_ffff) {
    throw new Error('chainId must be a positive 32-bit integer.');
  }
  const v = resolveVaultConfig(input.mode, input.vault, input.vaultAddress, input.domainVersion);
  const asset = resolveAirgapAsset(input.asset, input.assetDecimals);
  const slipId = parseUint256BigInt(input.slipId, 'slipId');
  if (slipId <= 0n) throw new Error('slipId / slotId must be positive.');
  const slipAmount = parseUint256BigInt(input.slipAmount, 'slipAmount');
  if (slipAmount <= 0n) throw new Error('slipAmount must be positive.');

  const nonce = input.mode === 'pq_spend' ? 0n : parseUint256BigInt(input.nonce ?? 0n, 'nonce');
  const recipient = getAddress(input.recipient);
  if (recipient === ZERO_ADDRESS) throw new Error('recipient cannot be zero address.');

  const relayer = input.relayer ? getAddress(input.relayer) : ZERO_ADDRESS;
  const relayerFee = input.mode === 'pq_spend' ? parseUint256BigInt(input.relayerFee ?? 0n, 'relayerFee') : 0n;

  let payoutAmount: bigint | undefined;
  if (input.mode === 'v32_split') {
    if (input.payoutAmount === undefined) throw new Error('payoutAmount is required for v32_split.');
    payoutAmount = parseUint256BigInt(input.payoutAmount, 'payoutAmount');
    if (payoutAmount <= 0n || payoutAmount >= slipAmount) {
      throw new Error('v32_split payoutAmount must be strictly between 0 and slipAmount.');
    }
    if (input.changeIndex === undefined) {
      throw new Error('Explicit changeIndex is required for cold-reserve split.');
    }
  } else if (input.mode === 'pq_spend') {
    payoutAmount = parseUint256BigInt(input.payoutAmount ?? slipAmount, 'payoutAmount');
    if (payoutAmount <= 0n || payoutAmount + relayerFee > slipAmount) {
      throw new Error('pq_spend payoutAmount + relayerFee cannot exceed slot amount.');
    }
    if (payoutAmount + relayerFee < slipAmount && input.changeIndex === undefined) {
      throw new Error('Explicit changeIndex is required when pq_spend retains change.');
    }
  }

  if (
    input.sourceIndexHint !== undefined &&
    input.changeIndex !== undefined &&
    input.sourceIndexHint === input.changeIndex
  ) {
    throw new Error('changeIndex cannot equal sourceIndexHint (fresh destination index required).');
  }

  const deadline = parseUint256BigInt(input.deadline ?? 0n, 'deadline');
  if (input.mode !== 'pq_spend' && deadline <= 0n) {
    throw new Error('deadline must be > 0 Unix seconds for EIP-712 permits.');
  }
  if (deadline > MAX_UINT48) throw new Error('deadline exceeds uint48.');

  const changeReceiver =
    input.mode === 'v32_split' && input.changeReceiver
      ? getAddress(input.changeReceiver)
      : undefined;

  let flags = 0;
  if (chainId !== BASE_CHAIN_ID) flags |= FLAG_CUSTOM_CHAIN;
  if (v.isCustomVault) flags |= FLAG_CUSTOM_VAULT;
  if (v.domainVersion === '2') flags |= FLAG_DOMAIN_V2;
  if (relayer !== ZERO_ADDRESS) flags |= FLAG_PINNED_RELAYER;
  if (input.sourceIndexHint !== undefined) flags |= FLAG_SOURCE_INDEX;
  if (input.changeIndex !== undefined) flags |= FLAG_CHANGE_INDEX;
  if (
    (input.mode === 'pq_spend' && input.expectedPqRoot) ||
    (input.mode !== 'pq_spend' && input.expectedClaimSigner)
  ) {
    flags |= FLAG_EXPECTED_SIGNER;
  }
  if (changeReceiver) flags |= FLAG_CUSTOM_CHANGE_RECEIVER;

  const chunks: Uint8Array[] = [
    Uint8Array.from([(1 << 4) | (modeCode & 0x0f), v.vaultCode & 0xff, flags & 0xff]),
  ];
  if (flags & FLAG_CUSTOM_CHAIN) chunks.push(encodeU32BE(chainId, 'chainId'));
  if (flags & FLAG_CUSTOM_VAULT) chunks.push(addrToBytes20(v.vaultAddress, 'vaultAddress'));
  if (flags & FLAG_PINNED_RELAYER) chunks.push(addrToBytes20(relayer, 'relayer'));
  if (flags & FLAG_SOURCE_INDEX) chunks.push(encodeU16BE(input.sourceIndexHint!, 'sourceIndexHint'));
  if (flags & FLAG_CHANGE_INDEX) chunks.push(encodeU16BE(input.changeIndex!, 'changeIndex'));
  if (flags & FLAG_EXPECTED_SIGNER) {
    if (input.mode === 'pq_spend') {
      chunks.push(hex32ToBytesStrict(input.expectedPqRoot!, 'expectedPqRoot'));
    } else {
      chunks.push(addrToBytes20(input.expectedClaimSigner!, 'expectedClaimSigner'));
    }
  }
  if (flags & FLAG_CUSTOM_CHANGE_RECEIVER) {
    chunks.push(addrToBytes20(changeReceiver!, 'changeReceiver'));
  }

  chunks.push(encodeUvarint(slipId, 'slipId'));
  chunks.push(Uint8Array.from([asset.code & 0xff]));
  if (asset.code === ASSET_CUSTOM_CODE) {
    chunks.push(addrToBytes20(asset.address, 'asset.address'));
    chunks.push(Uint8Array.from([asset.decimals & 0xff]));
  }
  chunks.push(encodeUvarint(slipAmount, 'slipAmount'));
  if (input.mode !== 'pq_spend') {
    chunks.push(encodeUvarint(nonce, 'nonce'));
  }
  chunks.push(addrToBytes20(recipient, 'recipient'));
  if (input.mode === 'v32_split' || input.mode === 'pq_spend') {
    chunks.push(encodeUvarint(payoutAmount!, 'payoutAmount'));
  }
  if (input.mode === 'pq_spend') {
    chunks.push(encodeUvarint(relayerFee, 'relayerFee'));
  }
  chunks.push(encodeU48BE(deadline, 'deadline'));

  return appendCrc16AndEncode(AIRGAP_REQ_PREFIX, concatUint8(chunks));
}

export function decodeAirgapRequestQr(qrText: string): DecodedAirgapRequest {
  const { bytes, crc16 } = decodeCrc16Payload(qrText, AIRGAP_REQ_PREFIX, 'Air-gap request QR');
  let off = 0;
  const verMode = bytes[off++]!;
  const version = (verMode >> 4) & 0x0f;
  if (version !== 1) throw new Error(`Unsupported request QR version ${version}.`);
  const mode = CODE_TO_MODE[verMode & 0x0f];
  if (!mode) throw new Error('Invalid mode in request QR.');

  const vaultCode = bytes[off++]!;
  const vault = CODE_TO_VAULT_NAME.get(vaultCode);
  if (!vault) throw new Error(`Invalid vault code ${vaultCode} in request QR.`);
  if (mode === 'pq_spend' && vault !== 'pq_v1' && vault !== 'custom') {
    throw new Error('pq_spend request must target pq_v1 or custom vault.');
  }

  const flags = bytes[off++]!;
  const chainId = flags & FLAG_CUSTOM_CHAIN ? Number(readU32BE(bytes, off, 'chainId')) : BASE_CHAIN_ID;
  if (flags & FLAG_CUSTOM_CHAIN) off += 4;
  if (chainId <= 0) throw new Error('Invalid chainId in request QR.');

  let vaultAddr: Address;
  if (flags & FLAG_CUSTOM_VAULT) {
    if (off + 20 > bytes.length) throw new Error('Truncated vaultAddress in request QR.');
    vaultAddr = bytesToAddress(bytes.subarray(off, off + 20));
    off += 20;
  } else {
    if (vault === 'pq_v1' || vault === 'custom') {
      throw new Error(`Missing vaultAddress for ${vault} request QR.`);
    }
    vaultAddr = vaultAddress(vault);
  }
  if (vaultAddr === ZERO_ADDRESS) throw new Error('Zero vaultAddress in request QR.');

  const domainVersion: '2' | '3' = flags & FLAG_DOMAIN_V2 ? '2' : vault === 'v2' ? '2' : '3';

  let relayer: Address = ZERO_ADDRESS;
  if (flags & FLAG_PINNED_RELAYER) {
    if (off + 20 > bytes.length) throw new Error('Truncated relayer in request QR.');
    relayer = bytesToAddress(bytes.subarray(off, off + 20));
    off += 20;
    if (relayer === ZERO_ADDRESS) throw new Error('Pinned relayer cannot be zero.');
  }

  let sourceIndexHint: number | undefined;
  if (flags & FLAG_SOURCE_INDEX) {
    sourceIndexHint = readU16BE(bytes, off, 'sourceIndexHint');
    off += 2;
  }

  let changeIndex: number | undefined;
  if (flags & FLAG_CHANGE_INDEX) {
    changeIndex = readU16BE(bytes, off, 'changeIndex');
    off += 2;
  }

  let expectedClaimSigner: Address | undefined;
  let expectedPqRoot: Hex | undefined;
  if (flags & FLAG_EXPECTED_SIGNER) {
    if (mode === 'pq_spend') {
      if (off + 32 > bytes.length) throw new Error('Truncated expectedPqRoot in request QR.');
      expectedPqRoot = bytes32ToHex(bytes.subarray(off, off + 32));
      off += 32;
    } else {
      if (off + 20 > bytes.length) throw new Error('Truncated expectedClaimSigner in request QR.');
      expectedClaimSigner = bytesToAddress(bytes.subarray(off, off + 20));
      off += 20;
    }
  }

  let changeReceiver: Address | undefined;
  if (flags & FLAG_CUSTOM_CHANGE_RECEIVER) {
    if (mode !== 'v32_split') throw new Error('Unexpected changeReceiver flag outside v32_split.');
    if (off + 20 > bytes.length) throw new Error('Truncated changeReceiver in request QR.');
    changeReceiver = bytesToAddress(bytes.subarray(off, off + 20));
    off += 20;
  }

  const slipIdRes = decodeUvarint(bytes, off, 'slipId');
  const slipId = slipIdRes.value;
  off = slipIdRes.nextOffset;
  if (slipId <= 0n) throw new Error('slipId cannot be zero in request QR.');

  if (off >= bytes.length) throw new Error('Truncated asset code in request QR.');
  const assetCode = bytes[off++]!;
  let asset: AirgapAssetDescriptor;
  if (assetCode === ASSET_ETH_CODE) asset = resolveAirgapAsset('ETH');
  else if (assetCode === ASSET_USDC_CODE) asset = resolveAirgapAsset('USDC');
  else if (assetCode === ASSET_CBBTC_CODE) asset = resolveAirgapAsset('cbBTC');
  else if (assetCode === ASSET_NARA_CODE) asset = resolveAirgapAsset('NARA');
  else if (assetCode === ASSET_CUSTOM_CODE) {
    if (off + 21 > bytes.length) throw new Error('Truncated custom asset in request QR.');
    const customAddr = bytesToAddress(bytes.subarray(off, off + 20));
    const decimals = bytes[off + 20]!;
    off += 21;
    asset = resolveAirgapAsset(customAddr, decimals);
  } else {
    throw new Error(`Unsupported asset code ${assetCode} in request QR.`);
  }

  const slipAmtRes = decodeUvarint(bytes, off, 'slipAmount');
  const slipAmount = slipAmtRes.value;
  off = slipAmtRes.nextOffset;
  if (slipAmount <= 0n) throw new Error('slipAmount must be positive.');

  let nonce = 0n;
  if (mode !== 'pq_spend') {
    const nonceRes = decodeUvarint(bytes, off, 'nonce');
    nonce = nonceRes.value;
    off = nonceRes.nextOffset;
  }

  if (off + 20 > bytes.length) throw new Error('Truncated recipient in request QR.');
  const recipient = bytesToAddress(bytes.subarray(off, off + 20));
  off += 20;
  if (recipient === ZERO_ADDRESS) throw new Error('recipient cannot be zero in request QR.');

  let payoutAmount: bigint | undefined;
  if (mode === 'v32_split' || mode === 'pq_spend') {
    const payRes = decodeUvarint(bytes, off, 'payoutAmount');
    payoutAmount = payRes.value;
    off = payRes.nextOffset;
    if (payoutAmount <= 0n) throw new Error('payoutAmount must be positive.');
  }

  let relayerFee = 0n;
  if (mode === 'pq_spend') {
    const feeRes = decodeUvarint(bytes, off, 'relayerFee');
    relayerFee = feeRes.value;
    off = feeRes.nextOffset;
  }

  const deadline = readU48BE(bytes, off, 'deadline');
  off += 6;
  if (off !== bytes.length) {
    throw new Error('Request QR contains unexpected trailing bytes.');
  }

  if (mode !== 'pq_spend' && deadline <= 0n) {
    throw new Error('EIP-712 request deadline must be positive.');
  }
  if (mode === 'v32_split') {
    if (payoutAmount! >= slipAmount) {
      throw new Error('v32_split payoutAmount must be strictly less than slipAmount.');
    }
    if (changeIndex === undefined) {
      throw new Error('v32_split request is missing changeIndex.');
    }
  }
  if (mode === 'pq_spend') {
    if (payoutAmount! + relayerFee > slipAmount) {
      throw new Error('pq_spend payoutAmount + relayerFee exceeds slipAmount.');
    }
    if (payoutAmount! + relayerFee < slipAmount && changeIndex === undefined) {
      throw new Error('Partial pq_spend request is missing changeIndex.');
    }
  }
  if (sourceIndexHint !== undefined && changeIndex !== undefined && sourceIndexHint === changeIndex) {
    throw new Error('Request QR sourceIndexHint cannot equal changeIndex.');
  }

  return {
    version: 1,
    mode,
    vault,
    vaultAddress: vaultAddr,
    chainId,
    domainVersion,
    slipId,
    asset,
    slipAmount,
    nonce,
    recipient,
    ...(payoutAmount !== undefined ? { payoutAmount } : {}),
    relayerFee,
    relayer,
    deadline,
    ...(sourceIndexHint !== undefined ? { sourceIndexHint } : {}),
    ...(changeIndex !== undefined ? { changeIndex } : {}),
    ...(changeReceiver !== undefined ? { changeReceiver } : {}),
    ...(expectedClaimSigner !== undefined ? { expectedClaimSigner } : {}),
    ...(expectedPqRoot !== undefined ? { expectedPqRoot } : {}),
    crc16,
  };
}

// ============================================================================
// CSRES1 / CSRES1P: Signed Air-Gap Approval QR & Multi-Frame Codec
// ============================================================================

export function encodeAirgapResponseQr(input: EncodeAirgapResponseInput): string {
  const modeCode = MODE_TO_CODE[input.mode];
  if (modeCode === undefined) throw new Error(`Unsupported response mode: ${String(input.mode)}.`);
  const chainId = input.chainId ?? BASE_CHAIN_ID;
  const v = resolveVaultConfig(input.mode, input.vault, input.vaultAddress, input.domainVersion);
  const slipId = parseUint256BigInt(input.slipId, 'slipId');
  if (slipId <= 0n) throw new Error('slipId cannot be zero.');
  const recipient = getAddress(input.recipient);
  if (recipient === ZERO_ADDRESS) throw new Error('recipient cannot be zero.');
  const relayer = input.relayer ? getAddress(input.relayer) : ZERO_ADDRESS;
  const deadline = parseUint256BigInt(input.deadline, 'deadline');
  if (input.mode !== 'pq_spend' && deadline <= 0n) {
    throw new Error('Response deadline must be > 0 for ECDSA permits.');
  }
  if (deadline > MAX_UINT48) throw new Error('deadline exceeds uint48.');

  let flags = 0;
  if (chainId !== BASE_CHAIN_ID) flags |= FLAG_CUSTOM_CHAIN;
  if (v.isCustomVault) flags |= FLAG_CUSTOM_VAULT;
  if (v.domainVersion === '2') flags |= FLAG_DOMAIN_V2;
  if (relayer !== ZERO_ADDRESS) flags |= FLAG_PINNED_RELAYER;
  if (input.changeIndex !== undefined) flags |= RES_FLAG_CHANGE_INDEX;

  let changeReceiver: Address | undefined;
  let newChangeSigner: Address | undefined;
  let changePqRoot: Hex | undefined;

  if (input.mode === 'v32_split') {
    if (!input.newChangeSigner) throw new Error('newChangeSigner required for v32_split response.');
    newChangeSigner = getAddress(input.newChangeSigner);
    if (input.changeReceiver) {
      const cr = getAddress(input.changeReceiver);
      if (cr.toLowerCase() !== newChangeSigner.toLowerCase()) {
        changeReceiver = cr;
        flags |= RES_FLAG_CUSTOM_CHANGE_RECEIVER;
      }
    }
  } else if (input.mode === 'pq_spend' && input.changePqRoot) {
    const normalizedRoot = `0x${hex32ToBytesStrict(input.changePqRoot, 'changePqRoot')
      .reduce((acc, b) => acc + b.toString(16).padStart(2, '0'), '')}` as Hex;
    if (normalizedRoot !== ZERO_BYTES32) {
      changePqRoot = normalizedRoot;
      flags |= RES_FLAG_CHANGE_PQ_ROOT;
    }
  }

  const chunks: Uint8Array[] = [
    Uint8Array.from([(1 << 4) | (modeCode & 0x0f), v.vaultCode & 0xff, flags & 0xff]),
  ];
  if (flags & FLAG_CUSTOM_CHAIN) chunks.push(encodeU32BE(chainId, 'chainId'));
  if (flags & FLAG_CUSTOM_VAULT) chunks.push(addrToBytes20(v.vaultAddress, 'vaultAddress'));
  if (flags & FLAG_PINNED_RELAYER) chunks.push(addrToBytes20(relayer, 'relayer'));
  if (flags & RES_FLAG_CHANGE_INDEX) chunks.push(encodeU16BE(input.changeIndex!, 'changeIndex'));
  if (flags & RES_FLAG_CUSTOM_CHANGE_RECEIVER) chunks.push(addrToBytes20(changeReceiver!, 'changeReceiver'));
  if (flags & RES_FLAG_CHANGE_PQ_ROOT) chunks.push(hex32ToBytesStrict(changePqRoot!, 'changePqRoot'));

  chunks.push(encodeUvarint(slipId, 'slipId'));

  if (input.mode === 'v32_cash') {
    if (!input.sig65) throw new Error('sig65 required for v32_cash response.');
    chunks.push(addrToBytes20(recipient, 'recipient'));
    chunks.push(encodeU48BE(deadline, 'deadline'));
    chunks.push(packEip2098Signature(input.sig65));
  } else if (input.mode === 'v32_split') {
    if (input.paymentAmount === undefined || !input.sig65) {
      throw new Error('paymentAmount and sig65 required for v32_split response.');
    }
    const paymentAmount = parseUint256BigInt(input.paymentAmount, 'paymentAmount');
    if (paymentAmount <= 0n) throw new Error('paymentAmount must be positive.');
    chunks.push(encodeUvarint(paymentAmount, 'paymentAmount'));
    chunks.push(addrToBytes20(recipient, 'recipient'));
    chunks.push(addrToBytes20(newChangeSigner!, 'newChangeSigner'));
    chunks.push(encodeU48BE(deadline, 'deadline'));
    chunks.push(packEip2098Signature(input.sig65));
  } else {
    if (
      input.payoutAmount === undefined ||
      !input.pubSeed ||
      !input.wotsSignature ||
      input.wotsSignature.length !== 67
    ) {
      throw new Error('payoutAmount, pubSeed, and 67-element wotsSignature required for pq_spend response.');
    }
    const payoutAmount = parseUint256BigInt(input.payoutAmount, 'payoutAmount');
    const relayerFee = parseUint256BigInt(input.relayerFee ?? 0n, 'relayerFee');
    chunks.push(addrToBytes20(recipient, 'recipient'));
    chunks.push(encodeUvarint(payoutAmount, 'payoutAmount'));
    chunks.push(encodeUvarint(relayerFee, 'relayerFee'));
    chunks.push(encodeU48BE(deadline, 'deadline'));
    chunks.push(hex32ToBytesStrict(input.pubSeed, 'pubSeed'));
    for (let i = 0; i < 67; i++) {
      chunks.push(hex32ToBytesStrict(input.wotsSignature[i]!, `wotsSignature[${i}]`));
    }
  }

  return appendCrc16AndEncode(AIRGAP_RES_PREFIX, concatUint8(chunks));
}

export function decodeAirgapResponseQr(qrText: string): DecodedAirgapResponse {
  const { bytes, crc16 } = decodeCrc16Payload(qrText, AIRGAP_RES_PREFIX, 'Air-gap response QR');
  let off = 0;
  const verMode = bytes[off++]!;
  const version = (verMode >> 4) & 0x0f;
  if (version !== 1) throw new Error(`Unsupported response QR version ${version}.`);
  const mode = CODE_TO_MODE[verMode & 0x0f];
  if (!mode) throw new Error('Invalid mode in response QR.');

  const vaultCode = bytes[off++]!;
  const vault = CODE_TO_VAULT_NAME.get(vaultCode);
  if (!vault) throw new Error(`Invalid vault code ${vaultCode} in response QR.`);

  const flags = bytes[off++]!;
  const chainId = flags & FLAG_CUSTOM_CHAIN ? Number(readU32BE(bytes, off, 'chainId')) : BASE_CHAIN_ID;
  if (flags & FLAG_CUSTOM_CHAIN) off += 4;
  if (chainId <= 0) throw new Error('Invalid chainId in response QR.');

  let vaultAddr: Address;
  if (flags & FLAG_CUSTOM_VAULT) {
    if (off + 20 > bytes.length) throw new Error('Truncated vaultAddress in response QR.');
    vaultAddr = bytesToAddress(bytes.subarray(off, off + 20));
    off += 20;
  } else {
    if (vault === 'pq_v1' || vault === 'custom') {
      throw new Error(`Missing vaultAddress for ${vault} response QR.`);
    }
    vaultAddr = vaultAddress(vault);
  }

  const domainVersion: '2' | '3' = flags & FLAG_DOMAIN_V2 ? '2' : vault === 'v2' ? '2' : '3';

  let relayer: Address = ZERO_ADDRESS;
  if (flags & FLAG_PINNED_RELAYER) {
    if (off + 20 > bytes.length) throw new Error('Truncated relayer in response QR.');
    relayer = bytesToAddress(bytes.subarray(off, off + 20));
    off += 20;
    if (relayer === ZERO_ADDRESS) throw new Error('Pinned relayer cannot be zero.');
  }

  let changeIndex: number | undefined;
  if (flags & RES_FLAG_CHANGE_INDEX) {
    changeIndex = readU16BE(bytes, off, 'changeIndex');
    off += 2;
  }

  let changeReceiver: Address | undefined;
  if (flags & RES_FLAG_CUSTOM_CHANGE_RECEIVER) {
    if (off + 20 > bytes.length) throw new Error('Truncated changeReceiver in response QR.');
    changeReceiver = bytesToAddress(bytes.subarray(off, off + 20));
    off += 20;
  }

  let changePqRoot: Hex = ZERO_BYTES32;
  if (flags & RES_FLAG_CHANGE_PQ_ROOT) {
    if (off + 32 > bytes.length) throw new Error('Truncated changePqRoot in response QR.');
    changePqRoot = bytes32ToHex(bytes.subarray(off, off + 32));
    off += 32;
  }

  const slipRes = decodeUvarint(bytes, off, 'slipId');
  const slipId = slipRes.value;
  off = slipRes.nextOffset;
  if (slipId <= 0n) throw new Error('slipId cannot be zero in response QR.');

  if (mode === 'v32_cash') {
    if (off + 90 !== bytes.length) {
      throw new Error('Unexpected payload length in v32_cash response QR.');
    }
    const recipient = bytesToAddress(bytes.subarray(off, off + 20));
    off += 20;
    const deadline = readU48BE(bytes, off, 'deadline');
    off += 6;
    const compact = bytes.subarray(off, off + 64);
    const sig65 = unpackEip2098Signature(compact);
    return {
      version: 1,
      mode,
      vault,
      vaultAddress: vaultAddr,
      chainId,
      domainVersion,
      slipId,
      recipient,
      relayer,
      deadline,
      ...(changeIndex !== undefined ? { changeIndex } : {}),
      sig2098: bytes32ToHex(compact.subarray(0, 32)).concat(
        bytes32ToHex(compact.subarray(32, 64)).slice(2),
      ) as Hex,
      sig65,
      crc16,
    };
  }

  if (mode === 'v32_split') {
    const payRes = decodeUvarint(bytes, off, 'paymentAmount');
    const paymentAmount = payRes.value;
    off = payRes.nextOffset;
    if (paymentAmount <= 0n) throw new Error('paymentAmount must be positive.');
    if (off + 110 !== bytes.length) {
      throw new Error('Unexpected payload length in v32_split response QR.');
    }
    const recipient = bytesToAddress(bytes.subarray(off, off + 20));
    off += 20;
    const newChangeSigner = bytesToAddress(bytes.subarray(off, off + 20));
    off += 20;
    const deadline = readU48BE(bytes, off, 'deadline');
    off += 6;
    const compact = bytes.subarray(off, off + 64);
    const sig65 = unpackEip2098Signature(compact);
    return {
      version: 1,
      mode,
      vault,
      vaultAddress: vaultAddr,
      chainId,
      domainVersion,
      slipId,
      recipient,
      relayer,
      deadline,
      paymentAmount,
      changeReceiver: changeReceiver ?? newChangeSigner,
      newChangeSigner,
      ...(changeIndex !== undefined ? { changeIndex } : {}),
      sig2098: bytes32ToHex(compact.subarray(0, 32)).concat(
        bytes32ToHex(compact.subarray(32, 64)).slice(2),
      ) as Hex,
      sig65,
      crc16,
    };
  }

  if (off + 20 > bytes.length) throw new Error('Truncated recipient in pq_spend response QR.');
  const recipient = bytesToAddress(bytes.subarray(off, off + 20));
  off += 20;
  const payoutRes = decodeUvarint(bytes, off, 'payoutAmount');
  const payoutAmount = payoutRes.value;
  off = payoutRes.nextOffset;
  const feeRes = decodeUvarint(bytes, off, 'relayerFee');
  const relayerFee = feeRes.value;
  off = feeRes.nextOffset;
  const deadline = readU48BE(bytes, off, 'deadline');
  off += 6;
  const expectedRest = 32 + 67 * 32;
  if (off + expectedRest !== bytes.length) {
    throw new Error('Unexpected WOTS+ payload length in pq_spend response QR.');
  }
  const pubSeed = bytes32ToHex(bytes.subarray(off, off + 32));
  off += 32;
  const wotsSignature: Hex[] = [];
  for (let i = 0; i < 67; i++) {
    wotsSignature.push(bytes32ToHex(bytes.subarray(off, off + 32)));
    off += 32;
  }

  return {
    version: 1,
    mode,
    vault,
    vaultAddress: vaultAddr,
    chainId,
    domainVersion,
    slipId,
    recipient,
    relayer,
    deadline,
    payoutAmount,
    relayerFee,
    changePqRoot,
    ...(changeIndex !== undefined ? { changeIndex } : {}),
    pubSeed,
    wotsSignature,
    crc16,
  };
}

function shortSid4(fullText: string): string {
  return createHash('sha256').update(fullText, 'utf8').digest('hex').slice(0, 4).toUpperCase();
}

export function encodePaginatedAirgapFrames(csres1Text: string, maxChunkChars = 510): string[] {
  const clean = String(csres1Text || '').trim();
  if (!clean.startsWith(AIRGAP_RES_PREFIX)) {
    throw new Error(`Expected ${AIRGAP_RES_PREFIX} payload for pagination.`);
  }
  if (!Number.isInteger(maxChunkChars) || maxChunkChars < 64 || maxChunkChars > 1800) {
    throw new Error('maxChunkChars must be 64..1800.');
  }
  const sid4 = shortSid4(clean);
  const chunks: string[] = [];
  for (let i = 0; i < clean.length; i += maxChunkChars) {
    chunks.push(clean.slice(i, i + maxChunkChars));
  }
  const total = chunks.length;
  return chunks.map((chunk, i) => `${AIRGAP_RES_PAGE_PREFIX}${i + 1}/${total}:${sid4}:${chunk}`);
}

export interface ParsedPaginatedAirgapFrame {
  readonly index: number;
  readonly total: number;
  readonly sid4: string;
  readonly chunk: string;
}

export function parsePaginatedAirgapFrame(rawFrame: string): ParsedPaginatedAirgapFrame {
  const trimmed = String(rawFrame || '').trim();
  const m = /^CSRES1P:(\d+)\/(\d+):([0-9A-Fa-f]{4}):([A-Za-z0-9_:-]+)$/.exec(trimmed);
  if (!m) {
    throw new Error('Malformed paginated air-gap response frame.');
  }
  const index = Number(m[1]);
  const total = Number(m[2]);
  if (!Number.isInteger(index) || !Number.isInteger(total) || total < 1 || index < 1 || index > total) {
    throw new Error('Invalid frame index/total in CSRES1P frame.');
  }
  return {
    index,
    total,
    sid4: m[3]!.toUpperCase(),
    chunk: m[4]!,
  };
}

export function assemblePaginatedAirgapFrames(frames: readonly string[]): string {
  if (!Array.isArray(frames) || frames.length === 0) {
    throw new Error('At least one CSRES1P frame is required.');
  }
  let total = -1;
  let sid4 = '';
  const byIndex = new Map<number, string>();
  for (const raw of frames) {
    const parsed = parsePaginatedAirgapFrame(raw);
    if (total === -1) {
      total = parsed.total;
      sid4 = parsed.sid4;
    } else if (parsed.total !== total || parsed.sid4 !== sid4) {
      throw new Error('Paginated air-gap frames belong to different sessions.');
    }
    const existing = byIndex.get(parsed.index);
    if (existing !== undefined && existing !== parsed.chunk) {
      throw new Error(`Conflicting content for frame ${parsed.index}/${total}.`);
    }
    byIndex.set(parsed.index, parsed.chunk);
  }
  if (byIndex.size !== total) {
    throw new Error(`Missing paginated air-gap frames (${byIndex.size}/${total} collected).`);
  }
  let full = '';
  for (let i = 1; i <= total; i++) {
    full += byIndex.get(i)!;
  }
  if (shortSid4(full) !== sid4) {
    throw new Error('Reassembled CSRES1P payload failed session digest verification.');
  }
  decodeAirgapResponseQr(full);
  return full;
}

// ============================================================================
// Offline Air-Gap Request Signer & Online Verifier/Reconstructor
// ============================================================================

export async function signAirgapRequestOffline(params: {
  readonly request: string | DecodedAirgapRequest;
  readonly masterSeed?: Hex | Uint8Array | string;
  readonly directPrivateKey?: Hex | string;
  readonly maxScan?: number;
  readonly preferCs1ForCash?: boolean;
  readonly allowUnsafeWotsReuse?: boolean;
}): Promise<OfflineSignAirgapResult> {
  const req =
    typeof params.request === 'string' ? decodeAirgapRequestQr(params.request) : params.request;
  const maxScan = params.maxScan ?? 256;
  const preferCs1ForCash = params.preferCs1ForCash ?? true;

  if (!params.masterSeed && !params.directPrivateKey) {
    throw new Error('Either masterSeed or directPrivateKey is required to sign offline.');
  }

  if (req.mode === 'pq_spend') {
    if (!params.masterSeed) {
      throw new Error('pq_spend cold-reserve signing requires the reconstructed 32-byte masterSeed.');
    }
    let resolvedChild: ColdReserveWotsChild | undefined;
    if (req.sourceIndexHint !== undefined) {
      const cand = deriveColdReserveWotsChild({
        masterSeed: params.masterSeed,
        vaultAddress: req.vaultAddress,
        index: req.sourceIndexHint,
        chainId: req.chainId,
      });
      if (req.expectedPqRoot && cand.pqRoot.toLowerCase() !== req.expectedPqRoot.toLowerCase()) {
        throw new Error(`Seed at index #${req.sourceIndexHint} does not match expected pqRoot.`);
      }
      resolvedChild = cand;
    } else {
      for (let i = 0; i < maxScan; i++) {
        const cand = deriveColdReserveWotsChild({
          masterSeed: params.masterSeed,
          vaultAddress: req.vaultAddress,
          index: i,
          chainId: req.chainId,
        });
        if (!req.expectedPqRoot || cand.pqRoot.toLowerCase() === req.expectedPqRoot.toLowerCase()) {
          resolvedChild = cand;
          break;
        }
      }
    }
    if (!resolvedChild) {
      throw new Error('Backup shares do not match this WOTS+ slot root within scan window.');
    }

    const payoutAmount = req.payoutAmount ?? req.slipAmount;
    const hasChange = payoutAmount + req.relayerFee < req.slipAmount;
    let changePqRoot: Hex = ZERO_BYTES32;
    let changeChildIndex: number | undefined;
    if (hasChange) {
      if (req.changeIndex === undefined) {
        throw new Error('Partial pq_spend requires explicit changeIndex.');
      }
      if (req.changeIndex === resolvedChild.index) {
        throw new Error('Refusing partial pq_spend: changeIndex equals sourceIndex (one-time rule).');
      }
      const nextChild = deriveColdReserveWotsChild({
        masterSeed: params.masterSeed,
        vaultAddress: req.vaultAddress,
        index: req.changeIndex,
        chainId: req.chainId,
      });
      if (nextChild.pqRoot.toLowerCase() === resolvedChild.pqRoot.toLowerCase()) {
        throw new Error('Derived changePqRoot collides with spent root.');
      }
      changePqRoot = nextChild.pqRoot;
      changeChildIndex = req.changeIndex;
    }

    const signed = signWotsSpend(
      { masterSeed: resolvedChild.masterSeed, pubSeed: resolvedChild.pubSeed },
      {
        vaultAddress: req.vaultAddress,
        slotId: req.slipId,
        recipient: req.recipient,
        payoutAmount,
        changePqRoot,
        relayer: req.relayer,
        relayerFee: req.relayerFee,
        deadline: req.deadline,
        chainId: req.chainId,
      },
      { allowUnsafeReuse: params.allowUnsafeWotsReuse },
    );

    const qrText = encodeAirgapResponseQr({
      mode: 'pq_spend',
      vault: req.vault,
      vaultAddress: req.vaultAddress,
      chainId: req.chainId,
      slipId: req.slipId,
      recipient: req.recipient,
      relayer: req.relayer,
      deadline: req.deadline,
      payoutAmount,
      relayerFee: req.relayerFee,
      changePqRoot,
      ...(changeChildIndex !== undefined ? { changeIndex: changeChildIndex } : {}),
      pubSeed: signed.pubSeed,
      wotsSignature: signed.signature,
    });
    const frames = encodePaginatedAirgapFrames(qrText);
    return {
      qrText,
      frames,
      format: 'CSRES1P',
      mode: 'pq_spend',
      sourceIndex: resolvedChild.index,
      ...(changeChildIndex !== undefined ? { changeIndex: changeChildIndex } : {}),
      pqRoot: signed.pqRoot,
      changePqRoot,
      digest: signed.spendDigest,
      calldata: signed.calldata,
      to: signed.to,
    };
  }

  // ECDSA modes (v32_cash / v32_split)
  let claimKey: Hex | undefined;
  let sourceIndex: number | undefined;
  if (params.directPrivateKey) {
    const clean = `0x${params.directPrivateKey.trim().replace(/^0x/i, '').toLowerCase()}` as Hex;
    const addr = privateKeyToAddress(clean);
    if (
      req.expectedClaimSigner &&
      addr.toLowerCase() !== req.expectedClaimSigner.toLowerCase()
    ) {
      throw new Error('Provided direct key does not match request expectedClaimSigner.');
    }
    claimKey = clean;
  } else if (params.masterSeed) {
    if (req.sourceIndexHint !== undefined) {
      const cand = deriveColdReserveEcdsaChild({
        masterSeed: params.masterSeed,
        vaultAddress: req.vaultAddress,
        index: req.sourceIndexHint,
        chainId: req.chainId,
      });
      if (
        !req.expectedClaimSigner ||
        cand.address.toLowerCase() === req.expectedClaimSigner.toLowerCase()
      ) {
        claimKey = cand.privateKey;
        sourceIndex = cand.index;
      }
    }
    if (!claimKey) {
      const seedBytes = parseNonZeroSeedBytes(params.masterSeed);
      const scalar = BigInt(bytes32ToHex(seedBytes));
      seedBytes.fill(0);
      if (scalar > 0n && scalar < SECP256K1_ORDER) {
        const directHex =
          params.masterSeed instanceof Uint8Array
            ? bytes32ToHex(params.masterSeed)
            : (`0x${String(params.masterSeed).trim().replace(/^0x/i, '').toLowerCase()}` as Hex);
        const directAddr = privateKeyToAddress(directHex);
        if (req.expectedClaimSigner && directAddr.toLowerCase() === req.expectedClaimSigner.toLowerCase()) {
          claimKey = directHex;
        }
      }
    }
    if (!claimKey) {
      for (let i = 0; i < maxScan; i++) {
        const cand = deriveColdReserveEcdsaChild({
          masterSeed: params.masterSeed,
          vaultAddress: req.vaultAddress,
          index: i,
          chainId: req.chainId,
        });
        if (!req.expectedClaimSigner || cand.address.toLowerCase() === req.expectedClaimSigner.toLowerCase()) {
          claimKey = cand.privateKey;
          sourceIndex = cand.index;
          break;
        }
      }
    }
  }

  if (!claimKey) {
    throw new Error('Backup shares do not match this slip signer within cold-reserve index range.');
  }
  const signerAddress = privateKeyToAddress(claimKey);
  const vaultDomainTarget =
    req.vault !== 'custom' && req.vault !== 'pq_v1' && req.vaultAddress.toLowerCase() === vaultAddress(req.vault).toLowerCase()
      ? req.vault
      : req.vaultAddress;

  if (req.mode === 'v32_cash') {
    const canUseCompactCs1 =
      preferCs1ForCash &&
      req.vault !== 'custom' &&
      req.vault !== 'pq_v1' &&
      req.chainId === BASE_CHAIN_ID &&
      req.slipId <= MAX_UINT32 &&
      req.deadline <= MAX_UINT32 &&
      req.relayer === ZERO_ADDRESS &&
      req.domainVersion === (req.vault === 'v2' ? '2' : '3') &&
      req.vaultAddress.toLowerCase() === vaultAddress(req.vault).toLowerCase();

    const signed = await signCashPermit(claimKey, {
      slipId: req.slipId,
      recipient: req.recipient,
      relayer: req.relayer,
      nonce: req.nonce,
      deadline: req.deadline,
      vault: vaultDomainTarget,
      domainVersion: req.domainVersion,
      chainId: req.chainId,
    });
    const calldata = encodeFunctionData({
      abi: CRYPTO_SLIP_VAULT_V32_ABI,
      functionName: 'cashWithPermit',
      args: [req.slipId, req.recipient, req.relayer, req.deadline, signed.signature],
    });

    if (canUseCompactCs1) {
      const compactBytes = new Uint8Array(95);
      const vaultCode = VAULT_NAME_TO_CODE[req.vault];
      compactBytes[0] = (1 << 5) | ((vaultCode & 0x03) << 3);
      compactBytes.set(encodeU32BE(req.slipId, 'slipId'), 1);
      compactBytes.set(addrToBytes20(req.recipient, 'recipient'), 5);
      compactBytes.set(encodeU32BE(req.deadline, 'deadline'), 25);
      compactBytes.set(packEip2098Signature(signed.signature), 29);
      const crc = crc16CcittFalse(compactBytes, 93);
      compactBytes[93] = (crc >> 8) & 0xff;
      compactBytes[94] = crc & 0xff;
      const qrText = `CS1${encodeBase64UrlNoPad(compactBytes)}`;
      return {
        qrText,
        frames: [qrText],
        format: 'CS1',
        mode: 'v32_cash',
        ...(sourceIndex !== undefined ? { sourceIndex } : {}),
        signerAddress,
        digest: signed.digest,
        calldata,
        to: req.vaultAddress,
      };
    }

    const qrText = encodeAirgapResponseQr({
      mode: 'v32_cash',
      vault: req.vault,
      vaultAddress: req.vaultAddress,
      chainId: req.chainId,
      domainVersion: req.domainVersion,
      slipId: req.slipId,
      recipient: req.recipient,
      relayer: req.relayer,
      deadline: req.deadline,
      sig65: signed.signature,
    });
    return {
      qrText,
      frames: [qrText],
      format: 'CSRES1',
      mode: 'v32_cash',
      ...(sourceIndex !== undefined ? { sourceIndex } : {}),
      signerAddress,
      digest: signed.digest,
      calldata,
      to: req.vaultAddress,
    };
  }

  // v32_split cold-reserve partial spend
  if (req.changeIndex === undefined) {
    throw new Error('v32_split requires explicit changeIndex.');
  }
  if (sourceIndex !== undefined && req.changeIndex === sourceIndex) {
    throw new Error('v32_split changeIndex cannot equal sourceIndex.');
  }
  if (!params.masterSeed) {
    throw new Error('v32_split cold-reserve deterministic change requires masterSeed.');
  }
  const changeChild = deriveColdReserveEcdsaChild({
    masterSeed: params.masterSeed,
    vaultAddress: req.vaultAddress,
    index: req.changeIndex,
    chainId: req.chainId,
  });
  if (changeChild.address.toLowerCase() === signerAddress.toLowerCase()) {
    throw new Error('Derived newChangeSigner collides with current slip claimSigner.');
  }
  const changeReceiver = req.changeReceiver ?? changeChild.address;
  const paymentAmount = req.payoutAmount!;

  const signed = await signSplitPermit(claimKey, {
    slipId: req.slipId,
    paymentAmount,
    merchant: req.recipient,
    changeReceiver,
    newChangeSigner: changeChild.address,
    relayer: req.relayer,
    nonce: req.nonce,
    deadline: req.deadline,
    vault: vaultDomainTarget,
    domainVersion: req.domainVersion,
    chainId: req.chainId,
  });
  const calldata = encodeFunctionData({
    abi: CRYPTO_SLIP_VAULT_V32_ABI,
    functionName: 'splitAndPayWithPermit',
    args: [
      req.slipId,
      paymentAmount,
      req.recipient,
      changeReceiver,
      changeChild.address,
      req.relayer,
      req.deadline,
      signed.signature,
    ],
  });
  const qrText = encodeAirgapResponseQr({
    mode: 'v32_split',
    vault: req.vault,
    vaultAddress: req.vaultAddress,
    chainId: req.chainId,
    domainVersion: req.domainVersion,
    slipId: req.slipId,
    recipient: req.recipient,
    relayer: req.relayer,
    deadline: req.deadline,
    paymentAmount,
    changeReceiver,
    newChangeSigner: changeChild.address,
    changeIndex: req.changeIndex,
    sig65: signed.signature,
  });
  return {
    qrText,
    frames: [qrText],
    format: 'CSRES1',
    mode: 'v32_split',
    ...(sourceIndex !== undefined ? { sourceIndex } : {}),
    changeIndex: req.changeIndex,
    signerAddress,
    newChangeSigner: changeChild.address,
    digest: signed.digest,
    calldata,
    to: req.vaultAddress,
  };
}

export async function reconstructAirgapApprovalCall(
  qrOrFrames: string | readonly string[],
  ctx: {
    readonly slipNonce?: bigint | number;
    readonly slipAmount?: bigint | number;
    readonly relayer?: Address | string;
    readonly carrierAddress?: Address | string;
    readonly expectedClaimSigner?: Address | string;
    readonly expectedPqRoot?: Hex | string;
    readonly pubSeed?: Hex | string;
    readonly domainVersion?: '2' | '3';
    readonly chainId?: number;
  } = {},
): Promise<ReconstructedAirgapApprovalCall> {
  if (Array.isArray(qrOrFrames)) {
    const assembled = assemblePaginatedAirgapFrames(qrOrFrames);
    const inner = await reconstructAirgapApprovalCall(assembled, ctx);
    return { ...inner, format: 'CSRES1P' };
  }

  const trimmed = String(qrOrFrames || '').trim();
  if (trimmed.startsWith(AIRGAP_RES_PAGE_PREFIX)) {
    const parts = trimmed.split(/\s+/).filter((t) => t.startsWith(AIRGAP_RES_PAGE_PREFIX));
    const assembled = assemblePaginatedAirgapFrames(parts);
    const inner = await reconstructAirgapApprovalCall(assembled, ctx);
    return { ...inner, format: 'CSRES1P' };
  }

  if (trimmed.startsWith('CS1') && !trimmed.startsWith(AIRGAP_RES_PREFIX)) {
    if (ctx.slipNonce === undefined) {
      throw new Error('slipNonce is required to verify and reconstruct a CS1 compact packet.');
    }
    const decoded = decodeCompactPacket(trimmed);
    const call = await reconstructCompactPacketCall(decoded, {
      slipNonce: ctx.slipNonce,
      slipAmount: ctx.slipAmount,
      relayer: ctx.relayer,
      carrierAddress: ctx.carrierAddress,
      expectedClaimSigner: ctx.expectedClaimSigner,
      domainVersion: ctx.domainVersion,
      chainId: ctx.chainId,
    });
    const isCash = call.mode === 'cash';
    return {
      format: 'CS1',
      mode: isCash ? 'v32_cash' : 'carrier-split',
      vault: call.vault,
      to: call.to,
      calldata: call.calldata,
      value: call.value,
      chainId: call.chainId,
      slipId: call.slipId,
      recipient: call.recipient,
      relayer: call.relayer,
      deadline: call.deadline,
      digest: call.digest,
      recoveredClaimSigner: call.recoveredClaimSigner,
      ...(call.paymentAmount !== undefined ? { paymentAmount: call.paymentAmount } : {}),
      relayEndpoint: isCash ? '/api/relay/cash' : '/api/relay/split',
      relayBody: isCash
        ? {
            vault: call.to,
            slipId: call.slipId.toString(),
            recipient: call.recipient,
            relayer: call.relayer,
            deadline: call.deadline.toString(),
            signature: call.sig65,
          }
        : {
            vault: call.to,
            slipId: call.slipId.toString(),
            paymentAmount: call.paymentAmount!.toString(),
            merchant: call.recipient,
            changeReceiver: ctx.carrierAddress ? getAddress(ctx.carrierAddress) : undefined,
            newChangeSigner: ctx.carrierAddress ? getAddress(ctx.carrierAddress) : undefined,
            relayer: call.relayer,
            deadline: call.deadline.toString(),
            signature: call.sig65,
          },
    };
  }

  if (trimmed.startsWith('{')) {
    const pkt = parseSignedEscapePacket(trimmed);
    return {
      format: 'cryptoslip-signed-escape-v1',
      mode: pkt.mode === 'carrier-split' ? 'carrier-split' : pkt.mode === 'l1-force' ? 'l1-force' : pkt.mode === 'refund' ? 'refund' : 'v32_cash',
      vault: pkt.vault,
      to: pkt.to,
      calldata: pkt.calldata,
      value: BigInt(pkt.value),
      chainId: pkt.chainId,
      slipId: BigInt(pkt.slipId),
      ...(pkt.recipient ? { recipient: pkt.recipient } : {}),
      relayer: ZERO_ADDRESS,
      deadline: BigInt(pkt.deadline),
      ...(pkt.claimAddress ? { recoveredClaimSigner: pkt.claimAddress } : {}),
    };
  }

  const res = decodeAirgapResponseQr(trimmed);
  const vaultDomainTarget =
    res.vault !== 'custom' && res.vault !== 'pq_v1' && res.vaultAddress.toLowerCase() === vaultAddress(res.vault).toLowerCase()
      ? res.vault
      : res.vaultAddress;

  if (res.mode === 'pq_spend') {
    const spendParams = {
      vaultAddress: res.vaultAddress,
      slotId: res.slipId,
      recipient: res.recipient,
      payoutAmount: res.payoutAmount!,
      changePqRoot: res.changePqRoot ?? ZERO_BYTES32,
      relayer: res.relayer,
      relayerFee: res.relayerFee ?? 0n,
      deadline: res.deadline,
      chainId: res.chainId,
    };
    const digest = computePqSpendDigest(spendParams);
    const normalizedExpectedRoot = ctx.expectedPqRoot
      ? bytes32ToHex(hex32ToBytesStrict(ctx.expectedPqRoot, 'expectedPqRoot'))
      : undefined;
    if (normalizedExpectedRoot) {
      const ok = verifyWotsSignature(res.pubSeed!, digest, res.wotsSignature!, normalizedExpectedRoot);
      if (!ok) {
        throw new Error('WOTS+ signature verification failed against expectedPqRoot.');
      }
    }
    const calldata = encodePqSpendCalldata(spendParams, res.pubSeed!, res.wotsSignature!);
    return {
      format: 'CSRES1',
      mode: 'pq_spend',
      vault: res.vault,
      to: res.vaultAddress,
      calldata,
      value: 0n,
      chainId: res.chainId,
      slipId: res.slipId,
      recipient: res.recipient,
      relayer: res.relayer,
      deadline: res.deadline,
      digest,
      ...(normalizedExpectedRoot ? { verifiedPqRoot: normalizedExpectedRoot } : {}),
      payoutAmount: res.payoutAmount,
      relayerFee: res.relayerFee,
      changePqRoot: res.changePqRoot,
      ...(res.changeIndex !== undefined ? { changeIndex: res.changeIndex } : {}),
    };
  }

  if (ctx.slipNonce === undefined) {
    throw new Error('slipNonce is required to verify and reconstruct a CSRES1 permit.');
  }
  const slipNonce = BigInt(ctx.slipNonce);

  if (res.mode === 'v32_cash') {
    const td = buildCashPermitTypedData({
      slipId: res.slipId,
      recipient: res.recipient,
      relayer: res.relayer,
      nonce: slipNonce,
      deadline: res.deadline,
      vault: vaultDomainTarget,
      domainVersion: ctx.domainVersion ?? res.domainVersion,
      chainId: res.chainId,
    });
    const recovered = getAddress(await recoverAddress({ hash: td.digest, signature: res.sig65! }));
    if (ctx.expectedClaimSigner && recovered.toLowerCase() !== getAddress(ctx.expectedClaimSigner).toLowerCase()) {
      throw new Error(`CSRES1 cash signer mismatch: expected ${getAddress(ctx.expectedClaimSigner)}, got ${recovered}.`);
    }
    const calldata = encodeFunctionData({
      abi: CRYPTO_SLIP_VAULT_V32_ABI,
      functionName: 'cashWithPermit',
      args: [res.slipId, res.recipient, res.relayer, res.deadline, res.sig65!],
    });
    return {
      format: 'CSRES1',
      mode: 'v32_cash',
      vault: res.vault,
      to: res.vaultAddress,
      calldata,
      value: 0n,
      chainId: res.chainId,
      slipId: res.slipId,
      recipient: res.recipient,
      relayer: res.relayer,
      deadline: res.deadline,
      digest: td.digest,
      recoveredClaimSigner: recovered,
      relayEndpoint: '/api/relay/cash',
      relayBody: {
        vault: res.vaultAddress,
        slipId: res.slipId.toString(),
        recipient: res.recipient,
        relayer: res.relayer,
        deadline: res.deadline.toString(),
        signature: res.sig65!,
      },
    };
  }

  // v32_split
  const changeReceiver = res.changeReceiver ?? res.newChangeSigner!;
  const td = buildSplitPermitTypedData({
    slipId: res.slipId,
    paymentAmount: res.paymentAmount!,
    merchant: res.recipient,
    changeReceiver,
    newChangeSigner: res.newChangeSigner!,
    relayer: res.relayer,
    nonce: slipNonce,
    deadline: res.deadline,
    vault: vaultDomainTarget,
    domainVersion: ctx.domainVersion ?? res.domainVersion,
    chainId: res.chainId,
  });
  const recovered = getAddress(await recoverAddress({ hash: td.digest, signature: res.sig65! }));
  if (ctx.expectedClaimSigner && recovered.toLowerCase() !== getAddress(ctx.expectedClaimSigner).toLowerCase()) {
    throw new Error(`CSRES1 split signer mismatch: expected ${getAddress(ctx.expectedClaimSigner)}, got ${recovered}.`);
  }
  const calldata = encodeFunctionData({
    abi: CRYPTO_SLIP_VAULT_V32_ABI,
    functionName: 'splitAndPayWithPermit',
    args: [
      res.slipId,
      res.paymentAmount!,
      res.recipient,
      changeReceiver,
      res.newChangeSigner!,
      res.relayer,
      res.deadline,
      res.sig65!,
    ],
  });
  return {
    format: 'CSRES1',
    mode: 'v32_split',
    vault: res.vault,
    to: res.vaultAddress,
    calldata,
    value: 0n,
    chainId: res.chainId,
    slipId: res.slipId,
    recipient: res.recipient,
    relayer: res.relayer,
    deadline: res.deadline,
    digest: td.digest,
    recoveredClaimSigner: recovered,
    paymentAmount: res.paymentAmount,
    changeReceiver,
    newChangeSigner: res.newChangeSigner,
    ...(res.changeIndex !== undefined ? { changeIndex: res.changeIndex } : {}),
    ...(isV32ProtocolVault(res.vault) || res.vault === 'v3' || res.vault === 'v2'
      ? {
          relayEndpoint: '/api/relay/split' as const,
          relayBody: {
            vault: res.vaultAddress,
            slipId: res.slipId.toString(),
            paymentAmount: res.paymentAmount!.toString(),
            merchant: res.recipient,
            changeReceiver,
            newChangeSigner: res.newChangeSigner!,
            relayer: res.relayer,
            deadline: res.deadline.toString(),
            signature: res.sig65!,
          },
        }
      : {}),
  };
}

// ============================================================================
// CSWATCH1: Public-Only Cold Reserve Discovery QR (Zero Private Keys)
// ============================================================================

export function encodeWatchOnlyQr(input: {
  readonly kind: WatchOnlyKind;
  readonly vault?: AirgapVaultCodeName;
  readonly chainId?: number;
  readonly ecdsaVaultAddress?: Address | string;
  readonly pqVaultAddress?: Address | string;
  readonly startIndex?: number;
  readonly ecdsaAddresses?: readonly (Address | string)[];
  readonly pqRoots?: readonly (Hex | string)[];
}): string {
  const kindCode = WATCH_KIND_TO_CODE[input.kind];
  if (kindCode === undefined) throw new Error(`Unsupported watch-only kind: ${String(input.kind)}.`);
  const chainId = input.chainId ?? BASE_CHAIN_ID;
  const startIndex = input.startIndex ?? 0;
  if (!Number.isInteger(startIndex) || startIndex < 0 || startIndex > 0xffff) {
    throw new Error('startIndex must fit within uint16 (0..65535).');
  }
  const vault = input.vault ?? (input.kind === 'pq' ? 'pq_v1' : ISSUE_VAULT);
  const vaultCode = VAULT_NAME_TO_CODE[vault];
  if (vaultCode === undefined) throw new Error(`Unsupported watch vault tag: ${String(vault)}.`);

  const ecdsaList = (input.ecdsaAddresses ?? []).map((a) => getAddress(a));
  const pqList = (input.pqRoots ?? []).map(
    (r) => `0x${hex32ToBytesStrict(r, 'pqRoot').reduce((acc, b) => acc + b.toString(16).padStart(2, '0'), '')}` as Hex,
  );
  if (ecdsaList.length > 64) throw new Error('ecdsaAddresses count cannot exceed 64 per CSWATCH1 QR.');
  if (pqList.length > 32) throw new Error('pqRoots count cannot exceed 32 per CSWATCH1 QR.');
  if (ecdsaList.length === 0 && pqList.length === 0) {
    throw new Error('CSWATCH1 QR requires at least one public address or pqRoot.');
  }

  let flags = 0;
  if (chainId !== BASE_CHAIN_ID) flags |= WATCH_FLAG_CUSTOM_CHAIN;
  let customEcdsaVault: Address | undefined;
  if (input.ecdsaVaultAddress) {
    const addr = getAddress(input.ecdsaVaultAddress);
    if (vault === 'custom' || (vault !== 'pq_v1' && addr.toLowerCase() !== vaultAddress(vault).toLowerCase())) {
      customEcdsaVault = addr;
      flags |= WATCH_FLAG_CUSTOM_ECDSA_VAULT;
    }
  }
  let pqVault: Address | undefined;
  if (pqList.length > 0 || input.pqVaultAddress) {
    if (!input.pqVaultAddress) throw new Error('pqVaultAddress is required when encoding PQ roots.');
    pqVault = getAddress(input.pqVaultAddress);
    flags |= WATCH_FLAG_PQ_VAULT;
  }

  const chunks: Uint8Array[] = [
    Uint8Array.from([(1 << 4) | (kindCode & 0x0f), vaultCode & 0xff, flags & 0xff]),
  ];
  if (flags & WATCH_FLAG_CUSTOM_CHAIN) chunks.push(encodeU32BE(chainId, 'chainId'));
  if (flags & WATCH_FLAG_CUSTOM_ECDSA_VAULT) chunks.push(addrToBytes20(customEcdsaVault!, 'ecdsaVaultAddress'));
  if (flags & WATCH_FLAG_PQ_VAULT) chunks.push(addrToBytes20(pqVault!, 'pqVaultAddress'));
  chunks.push(encodeU16BE(startIndex, 'startIndex'));
  chunks.push(Uint8Array.from([ecdsaList.length & 0xff, pqList.length & 0xff]));
  for (const addr of ecdsaList) chunks.push(addrToBytes20(addr, 'ecdsaAddress'));
  for (const root of pqList) chunks.push(hex32ToBytesStrict(root, 'pqRoot'));

  return appendCrc16AndEncode(WATCH_ONLY_PREFIX, concatUint8(chunks));
}

export function decodeWatchOnlyQr(qrText: string): WatchOnlyDiscoveryPayload {
  const { bytes, crc16 } = decodeCrc16Payload(qrText, WATCH_ONLY_PREFIX, 'Watch-only discovery QR');
  let off = 0;
  const verKind = bytes[off++]!;
  if (((verKind >> 4) & 0x0f) !== 1) throw new Error('Unsupported CSWATCH1 version.');
  const kind = CODE_TO_WATCH_KIND[verKind & 0x0f];
  if (!kind) throw new Error('Invalid CSWATCH1 kind.');
  const vaultCode = bytes[off++]!;
  const vault = CODE_TO_VAULT_NAME.get(vaultCode);
  if (!vault) throw new Error(`Invalid CSWATCH1 vault code ${vaultCode}.`);
  const flags = bytes[off++]!;

  const chainId = flags & WATCH_FLAG_CUSTOM_CHAIN ? Number(readU32BE(bytes, off, 'chainId')) : BASE_CHAIN_ID;
  if (flags & WATCH_FLAG_CUSTOM_CHAIN) off += 4;

  let ecdsaVaultAddress: Address | undefined;
  if (flags & WATCH_FLAG_CUSTOM_ECDSA_VAULT) {
    if (off + 20 > bytes.length) throw new Error('Truncated ecdsaVaultAddress in CSWATCH1.');
    ecdsaVaultAddress = bytesToAddress(bytes.subarray(off, off + 20));
    off += 20;
  } else if (vault !== 'pq_v1' && vault !== 'custom') {
    ecdsaVaultAddress = vaultAddress(vault);
  }

  let pqVaultAddress: Address | undefined;
  if (flags & WATCH_FLAG_PQ_VAULT) {
    if (off + 20 > bytes.length) throw new Error('Truncated pqVaultAddress in CSWATCH1.');
    pqVaultAddress = bytesToAddress(bytes.subarray(off, off + 20));
    off += 20;
  }

  const startIndex = readU16BE(bytes, off, 'startIndex');
  off += 2;
  if (off + 2 > bytes.length) throw new Error('Truncated counts in CSWATCH1.');
  const ecdsaCount = bytes[off++]!;
  const pqCount = bytes[off++]!;
  if (ecdsaCount === 0 && pqCount === 0) throw new Error('CSWATCH1 contains zero discovery entries.');

  const expectedRemaining = ecdsaCount * 20 + pqCount * 32;
  if (off + expectedRemaining !== bytes.length) {
    throw new Error('CSWATCH1 length mismatch against declared entry counts.');
  }

  const ecdsaAddresses: Address[] = [];
  for (let i = 0; i < ecdsaCount; i++) {
    ecdsaAddresses.push(bytesToAddress(bytes.subarray(off, off + 20)));
    off += 20;
  }
  const pqRoots: Hex[] = [];
  for (let i = 0; i < pqCount; i++) {
    pqRoots.push(bytes32ToHex(bytes.subarray(off, off + 32)));
    off += 32;
  }

  return {
    version: 1,
    kind,
    vault,
    chainId,
    ...(ecdsaVaultAddress ? { ecdsaVaultAddress } : {}),
    ...(pqVaultAddress ? { pqVaultAddress } : {}),
    startIndex,
    ecdsaAddresses,
    pqRoots,
    crc16,
  };
}

export function deriveWatchOnlyQrFromSeed(params: {
  readonly masterSeed: Hex | Uint8Array | string;
  readonly kind?: WatchOnlyKind;
  readonly vault?: VaultTag | 'custom';
  readonly ecdsaVaultAddress?: Address | string;
  readonly pqVaultAddress?: Address | string;
  readonly chainId?: number;
  readonly startIndex?: number;
  readonly ecdsaCount?: number;
  readonly pqCount?: number;
}): { qrText: string; decoded: WatchOnlyDiscoveryPayload } {
  const kind = params.kind ?? (params.pqVaultAddress ? 'dual' : 'ecdsa');
  const startIndex = params.startIndex ?? 0;
  const chainId = params.chainId ?? BASE_CHAIN_ID;
  const vaultTag = params.vault ?? ISSUE_VAULT;
  const ecdsaVault =
    params.ecdsaVaultAddress
      ? getAddress(params.ecdsaVaultAddress)
      : vaultTag !== 'custom'
        ? vaultAddress(vaultTag)
        : undefined;

  const defaultEcdsaCount = kind === 'pq' ? 0 : kind === 'dual' ? 16 : 32;
  const defaultPqCount = kind === 'ecdsa' ? 0 : 16;
  const ecdsaCount = params.ecdsaCount ?? defaultEcdsaCount;
  const pqCount = params.pqCount ?? defaultPqCount;

  const ecdsaAddresses: Address[] = [];
  if (ecdsaCount > 0) {
    if (!ecdsaVault) throw new Error('ecdsaVaultAddress required to derive ECDSA watch list.');
    for (let i = 0; i < ecdsaCount; i++) {
      ecdsaAddresses.push(
        deriveColdReserveEcdsaChild({
          masterSeed: params.masterSeed,
          vaultAddress: ecdsaVault,
          index: startIndex + i,
          chainId,
        }).address,
      );
    }
  }

  const pqRoots: Hex[] = [];
  if (pqCount > 0) {
    if (!params.pqVaultAddress) throw new Error('pqVaultAddress required to derive PQ watch roots.');
    const pqVault = getAddress(params.pqVaultAddress);
    for (let i = 0; i < pqCount; i++) {
      pqRoots.push(
        deriveColdReserveWotsChild({
          masterSeed: params.masterSeed,
          vaultAddress: pqVault,
          index: startIndex + i,
          chainId,
        }).pqRoot,
      );
    }
  }

  const qrText = encodeWatchOnlyQr({
    kind,
    vault: kind === 'pq' ? 'pq_v1' : vaultTag,
    chainId,
    ecdsaVaultAddress: ecdsaVault,
    pqVaultAddress: params.pqVaultAddress,
    startIndex,
    ecdsaAddresses,
    pqRoots,
  });
  return { qrText, decoded: decodeWatchOnlyQr(qrText) };
}

// Keep unused ABI reference warning clear if tree-shaken in callers
export { CRYPTO_SLIP_PQ_VAULT_V1_ABI };
