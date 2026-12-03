import {
  encodeFunctionData,
  getAddress,
  recoverAddress,
  type Address,
  type Hex,
} from 'viem';
import { CRYPTO_SLIP_VAULT_V32_ABI } from './abi.js';
import {
  BASE_CHAIN_ID,
  ISSUE_VAULT,
  VAULTS,
  ZERO_ADDRESS,
  resolveAssetMetadata,
  vaultAddress,
  type VaultTag,
} from './constants.js';
import {
  buildCashPermitTypedData,
  buildSplitPermitTypedData,
  signCashPermit,
  signSplitPermit,
  splitSignatureVrs,
  type SlipSignerInput,
} from './permits.js';

export const COMPACT_PACKET_PREFIX = 'CS1' as const;
export const COMPACT_PACKET_VERSION = 1 as const;
export const MAX_COMPACT_PACKET_CHARS = 139 as const;

const SECP256K1_HALF_N =
  0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n;
const UINT32_MAX = 0xffff_ffffn;
const B64URL_ALPHABET =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

const VAULT_TO_CODE: Readonly<Record<VaultTag, number>> = {
  v33: 0,
  v32: 1,
  v3: 2,
  v2: 3,
};

const CODE_TO_VAULT: readonly VaultTag[] = ['v33', 'v32', 'v3', 'v2'];

export type CompactPacketMode = 'cash' | 'carrier-split';
export type CompactCarrierFeeFormat = 'bps' | 'exact';

export interface EncodeCompactCashPacketInput {
  slipId: bigint | number;
  recipient: Address | string;
  nonce: bigint | number;
  deadline: bigint | number;
  claimSigner: SlipSignerInput;
  relayer?: Address | string;
  relayerPinned?: boolean;
  vault?: VaultTag;
  vaultAddress?: Address | string;
  domainVersion?: '2' | '3';
  chainId?: number;
}

export interface EncodeCompactCarrierSplitPacketInput {
  slipId: bigint | number;
  recipient: Address | string;
  carrierAddress: Address | string;
  slipAmount: bigint | number;
  carrierFee?: bigint | number;
  carrierFeeBps?: number;
  feeFormat?: CompactCarrierFeeFormat;
  nonce: bigint | number;
  deadline: bigint | number;
  claimSigner: SlipSignerInput;
  relayerPinned?: boolean;
  vault?: VaultTag;
  vaultAddress?: Address | string;
  domainVersion?: '2' | '3';
  chainId?: number;
  assetOrAddress?: string;
}

export interface EncodedCompactPacket {
  readonly text: string;
  readonly bytes: Uint8Array;
  readonly lengthChars: number;
  readonly lengthBytes: number;
  readonly mode: CompactPacketMode;
  readonly vault: VaultTag;
  readonly slipId: bigint;
  readonly recipient: Address;
  readonly deadline: bigint;
  readonly digest: Hex;
  readonly sig65: Hex;
  readonly sig2098: Hex;
  readonly paymentAmount?: bigint;
  readonly carrierFee?: bigint;
  readonly carrierFeeBps?: number;
}

export interface DecodedCompactPacket {
  readonly version: number;
  readonly vault: VaultTag;
  readonly mode: CompactPacketMode;
  readonly relayerPinned: boolean;
  readonly feeFormat: CompactCarrierFeeFormat;
  readonly slipId: bigint;
  readonly recipient: Address;
  readonly carrierFeeBps?: number;
  readonly exactCarrierMantissa?: number;
  readonly exactCarrierExp10?: number;
  readonly exactCarrierFee?: bigint;
  readonly deadline: bigint;
  readonly sig2098: Hex;
  readonly sig65: Hex;
  readonly crc16: number;
  readonly lengthBytes: number;
}

export interface ReconstructCompactPacketContext {
  readonly slipNonce: bigint | number;
  readonly slipAmount?: bigint | number;
  readonly carrierAddress?: Address | string;
  readonly relayer?: Address | string;
  readonly vaultAddress?: Address | string;
  readonly domainVersion?: '2' | '3';
  readonly chainId?: number;
  readonly expectedClaimSigner?: Address | string;
}

export interface ReconstructedCompactPacketCall {
  readonly to: Address;
  readonly calldata: Hex;
  readonly value: bigint;
  readonly chainId: number;
  readonly vault: VaultTag;
  readonly slipId: bigint;
  readonly mode: CompactPacketMode;
  readonly functionName: 'cashWithPermit' | 'splitAndPayWithPermit';
  readonly recipient: Address;
  readonly relayer: Address;
  readonly deadline: bigint;
  readonly digest: Hex;
  readonly sig65: Hex;
  readonly recoveredClaimSigner: Address;
  readonly paymentAmount?: bigint;
  readonly carrierFee?: bigint;
}

export function crc16CcittFalse(bytes: Uint8Array, len: number = bytes.length): number {
  let crc = 0xffff;
  for (let i = 0; i < len; i++) {
    crc ^= ((bytes[i] ?? 0) & 0xff) << 8;
    for (let b = 0; b < 8; b++) {
      crc = (crc & 0x8000) !== 0 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
    }
  }
  return crc;
}

function encodeBase64UrlNoPad(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i] ?? 0;
    const b1 = i + 1 < bytes.length ? (bytes[i + 1] ?? 0) : 0;
    const b2 = i + 2 < bytes.length ? (bytes[i + 2] ?? 0) : 0;
    out += B64URL_ALPHABET[b0 >> 2];
    out += B64URL_ALPHABET[((b0 & 3) << 4) | (b1 >> 4)];
    if (i + 1 < bytes.length) out += B64URL_ALPHABET[((b1 & 15) << 2) | (b2 >> 6)];
    if (i + 2 < bytes.length) out += B64URL_ALPHABET[b2 & 63];
  }
  return out;
}

function decodeBase64Dual(rawBody: string): Uint8Array {
  const normalized = rawBody.trim().replace(/-/g, '+').replace(/_/g, '/');
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(normalized)) {
    throw new Error('Compact packet body contains invalid Base64 characters.');
  }
  const mod4 = normalized.length % 4;
  if (mod4 === 1) {
    throw new Error('Compact packet Base64 length is invalid.');
  }
  const padded =
    normalized.includes('=')
      ? normalized
      : mod4 === 0
        ? normalized
        : normalized + '='.repeat(4 - mod4);
  if (padded.length % 4 !== 0) {
    throw new Error('Compact packet Base64 padding is invalid.');
  }
  const buf = Buffer.from(padded, 'base64');
  // Reject non-canonical trailing pad bits when unpadded Base64 was passed.
  const reEncoded = buf.toString('base64').replace(/=+$/, '');
  if (reEncoded !== normalized.replace(/=+$/, '')) {
    throw new Error('Compact packet has non-canonical Base64 encoding.');
  }
  return new Uint8Array(buf);
}

function hexToBytesStrict(hex: string, expectedBytes: number, label: string): Uint8Array {
  const clean = hex.trim().replace(/^0x/i, '');
  if (clean.length !== expectedBytes * 2 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error(`Expected ${expectedBytes} bytes for ${label}.`);
  }
  const out = new Uint8Array(expectedBytes);
  for (let i = 0; i < expectedBytes; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToPrefixedHex(bytes: Uint8Array): Hex {
  let out = '0x';
  for (let i = 0; i < bytes.length; i++) {
    out += (bytes[i] ?? 0).toString(16).padStart(2, '0');
  }
  return out as Hex;
}

function writeUint32BE(buf: Uint8Array, offset: number, val: bigint): void {
  if (val < 0n || val > UINT32_MAX) {
    throw new Error(`Value ${val} exceeds uint32 compact packet limit (${UINT32_MAX}).`);
  }
  const n = Number(val);
  buf[offset] = (n >>> 24) & 0xff;
  buf[offset + 1] = (n >>> 16) & 0xff;
  buf[offset + 2] = (n >>> 8) & 0xff;
  buf[offset + 3] = n & 0xff;
}

function readUint32BE(buf: Uint8Array, offset: number): bigint {
  const n =
    (((buf[offset] ?? 0) << 24) >>> 0) +
    ((buf[offset + 1] ?? 0) << 16) +
    ((buf[offset + 2] ?? 0) << 8) +
    (buf[offset + 3] ?? 0);
  return BigInt(n >>> 0);
}

export function packEip2098Signature(sig65: Hex | string): Uint8Array {
  const parsed = splitSignatureVrs(sig65);
  const sBig = BigInt(parsed.s);
  if (sBig <= 0n || sBig > SECP256K1_HALF_N) {
    throw new Error('ECDSA signature s is not canonical low-s and cannot be EIP-2098 packed.');
  }
  const yParity = parsed.v === 28 ? 1n : 0n;
  const vsBig = sBig | (yParity << 255n);
  const vsHex = `0x${vsBig.toString(16).padStart(64, '0')}`;
  const out = new Uint8Array(64);
  out.set(hexToBytesStrict(parsed.r, 32, 'r'), 0);
  out.set(hexToBytesStrict(vsHex, 32, 'vs'), 32);
  return out;
}

export function unpackEip2098Signature(compact64: Uint8Array): Hex {
  if (compact64.length !== 64) {
    throw new Error(`Expected 64-byte EIP-2098 signature (got ${compact64.length}).`);
  }
  const rHex = bytesToPrefixedHex(compact64.subarray(0, 32)).slice(2);
  const vsBig = BigInt(bytesToPrefixedHex(compact64.subarray(32, 64)));
  const yParity = Number((vsBig >> 255n) & 1n);
  const sBig = vsBig & ((1n << 255n) - 1n);
  if (sBig <= 0n || sBig > SECP256K1_HALF_N) {
    throw new Error('Invalid EIP-2098 signature scalar s.');
  }
  const sHex = sBig.toString(16).padStart(64, '0');
  const vHex = (yParity + 27).toString(16).padStart(2, '0');
  return `0x${rHex}${sHex}${vHex}` as Hex;
}

export function encodeDecimalMantissaExp(amount: bigint): { mantissa: number; exp10: number } {
  if (amount <= 0n) {
    throw new Error('Carrier fee amount must be positive.');
  }
  let m = amount;
  let exp10 = 0;
  while (exp10 < 18 && m % 10n === 0n) {
    m /= 10n;
    exp10 += 1;
  }
  if (m > UINT32_MAX) {
    throw new Error(
      `Carrier fee ${amount} requires more than 32 bits of mantissa precision; use bps mode or a rounder fee.`,
    );
  }
  return { mantissa: Number(m), exp10 };
}

export async function encodeCompactCashPacket(
  input: EncodeCompactCashPacketInput,
): Promise<EncodedCompactPacket> {
  const vault = input.vault ?? ISSUE_VAULT;
  const slipId = BigInt(input.slipId);
  if (slipId <= 0n || slipId > UINT32_MAX) {
    throw new Error(`slipId ${slipId} must be in 1..${UINT32_MAX} for compact packet.`);
  }
  const deadline = BigInt(input.deadline);
  if (deadline <= 0n || deadline > UINT32_MAX) {
    throw new Error(`deadline ${deadline} must be in 1..${UINT32_MAX} for compact packet.`);
  }
  const recipient = getAddress(input.recipient);
  const relayer = input.relayer ? getAddress(input.relayer) : ZERO_ADDRESS;
  const relayerPinned = input.relayerPinned ?? relayer !== ZERO_ADDRESS;
  if (relayerPinned && relayer === ZERO_ADDRESS) {
    throw new Error('relayer must be non-zero when relayerPinned is true.');
  }

  const signed = await signCashPermit(input.claimSigner, {
    slipId,
    recipient,
    relayer,
    nonce: input.nonce,
    deadline,
    vault: input.vaultAddress ? getAddress(input.vaultAddress) : vault,
    domainVersion: input.domainVersion,
    chainId: input.chainId ?? BASE_CHAIN_ID,
  });

  const sig2098 = packEip2098Signature(signed.signature);
  const bytes = new Uint8Array(95);
  const flags =
    ((COMPACT_PACKET_VERSION & 0x07) << 5) |
    ((VAULT_TO_CODE[vault] & 0x03) << 3) |
    (relayerPinned ? 0x02 : 0x00);

  bytes[0] = flags;
  writeUint32BE(bytes, 1, slipId);
  bytes.set(hexToBytesStrict(recipient, 20, 'recipient'), 5);
  writeUint32BE(bytes, 25, deadline);
  bytes.set(sig2098, 29);
  const crc = crc16CcittFalse(bytes, 93);
  bytes[93] = (crc >> 8) & 0xff;
  bytes[94] = crc & 0xff;

  const text = `${COMPACT_PACKET_PREFIX}${encodeBase64UrlNoPad(bytes)}`;
  if (text.length > MAX_COMPACT_PACKET_CHARS) {
    throw new Error(`Encoded compact cash packet exceeds ${MAX_COMPACT_PACKET_CHARS} chars.`);
  }

  return {
    text,
    bytes,
    lengthChars: text.length,
    lengthBytes: bytes.length,
    mode: 'cash',
    vault,
    slipId,
    recipient,
    deadline,
    digest: signed.digest,
    sig65: signed.signature,
    sig2098: bytesToPrefixedHex(sig2098),
  };
}

export async function encodeCompactCarrierSplitPacket(
  input: EncodeCompactCarrierSplitPacketInput,
): Promise<EncodedCompactPacket> {
  const vault = input.vault ?? ISSUE_VAULT;
  const slipId = BigInt(input.slipId);
  const slipAmount = BigInt(input.slipAmount);
  const deadline = BigInt(input.deadline);
  if (slipId <= 0n || slipId > UINT32_MAX) {
    throw new Error(`slipId ${slipId} must be in 1..${UINT32_MAX} for compact packet.`);
  }
  if (deadline <= 0n || deadline > UINT32_MAX) {
    throw new Error(`deadline ${deadline} must be in 1..${UINT32_MAX} for compact packet.`);
  }
  if (slipAmount <= 0n) {
    throw new Error('slipAmount must be positive.');
  }

  const recipient = getAddress(input.recipient);
  const carrier = getAddress(input.carrierAddress);
  if (recipient === ZERO_ADDRESS || carrier === ZERO_ADDRESS) {
    throw new Error('recipient and carrierAddress cannot be zero.');
  }

  let feeFormat: CompactCarrierFeeFormat;
  if (input.feeFormat) {
    feeFormat = input.feeFormat;
  } else if (input.carrierFeeBps !== undefined) {
    feeFormat = 'bps';
  } else {
    feeFormat = 'exact';
  }

  let carrierFee: bigint;
  let carrierFeeBps = 0;
  let exactMantissa = 0;
  let exactExp10 = 0;

  if (feeFormat === 'bps') {
    const bps = input.carrierFeeBps ?? 100;
    if (!Number.isInteger(bps) || bps <= 0 || bps > 10_000) {
      throw new Error(`carrierFeeBps must be an integer in 1..10000 (got ${bps}).`);
    }
    carrierFeeBps = bps;
    carrierFee = (slipAmount * BigInt(bps)) / 10_000n;
  } else {
    if (input.carrierFee === undefined) {
      throw new Error('carrierFee is required when feeFormat is "exact".');
    }
    const rawFee = BigInt(input.carrierFee);
    const enc = encodeDecimalMantissaExp(rawFee);
    exactMantissa = enc.mantissa;
    exactExp10 = enc.exp10;
    carrierFee = BigInt(exactMantissa) * 10n ** BigInt(exactExp10);
  }

  if (carrierFee <= 0n || carrierFee >= slipAmount) {
    throw new Error('carrierFee must be strictly between 0 and slipAmount.');
  }
  if (input.assetOrAddress) {
    const min = resolveAssetMetadata(input.assetOrAddress).minSlipAmountV33;
    if (carrierFee < min || slipAmount - carrierFee < min) {
      throw new Error(`Carrier split portions must meet ${vault} minimum (${min}).`);
    }
  }

  const paymentAmount = slipAmount - carrierFee;
  const relayerPinned = input.relayerPinned ?? false;
  const relayer = relayerPinned ? carrier : ZERO_ADDRESS;

  const signed = await signSplitPermit(input.claimSigner, {
    slipId,
    paymentAmount,
    merchant: recipient,
    changeReceiver: carrier,
    newChangeSigner: carrier,
    relayer,
    nonce: input.nonce,
    deadline,
    vault: input.vaultAddress ? getAddress(input.vaultAddress) : vault,
    domainVersion: input.domainVersion,
    chainId: input.chainId ?? BASE_CHAIN_ID,
  });

  const sig2098 = packEip2098Signature(signed.signature);
  const totalBytes = feeFormat === 'bps' ? 97 : 100;
  const bytes = new Uint8Array(totalBytes);
  const flags =
    ((COMPACT_PACKET_VERSION & 0x07) << 5) |
    ((VAULT_TO_CODE[vault] & 0x03) << 3) |
    0x04 |
    (relayerPinned ? 0x02 : 0x00) |
    (feeFormat === 'exact' ? 0x01 : 0x00);

  bytes[0] = flags;
  writeUint32BE(bytes, 1, slipId);
  bytes.set(hexToBytesStrict(recipient, 20, 'recipient'), 5);

  let cursor = 25;
  if (feeFormat === 'bps') {
    bytes[cursor] = (carrierFeeBps >> 8) & 0xff;
    bytes[cursor + 1] = carrierFeeBps & 0xff;
    cursor += 2;
  } else {
    writeUint32BE(bytes, cursor, BigInt(exactMantissa));
    bytes[cursor + 4] = exactExp10 & 0xff;
    cursor += 5;
  }

  writeUint32BE(bytes, cursor, deadline);
  cursor += 4;
  bytes.set(sig2098, cursor);
  cursor += 64;
  const crc = crc16CcittFalse(bytes, cursor);
  bytes[cursor] = (crc >> 8) & 0xff;
  bytes[cursor + 1] = crc & 0xff;

  const text = `${COMPACT_PACKET_PREFIX}${encodeBase64UrlNoPad(bytes)}`;
  if (text.length > MAX_COMPACT_PACKET_CHARS) {
    throw new Error(`Encoded compact split packet exceeds ${MAX_COMPACT_PACKET_CHARS} chars.`);
  }

  return {
    text,
    bytes,
    lengthChars: text.length,
    lengthBytes: bytes.length,
    mode: 'carrier-split',
    vault,
    slipId,
    recipient,
    deadline,
    digest: signed.digest,
    sig65: signed.signature,
    sig2098: bytesToPrefixedHex(sig2098),
    paymentAmount,
    carrierFee,
    ...(feeFormat === 'bps' ? { carrierFeeBps } : {}),
  };
}

export function decodeCompactPacket(raw: string): DecodedCompactPacket {
  const cleaned = (raw || '').trim().replace(/\s+/g, '');
  if (!cleaned.startsWith(COMPACT_PACKET_PREFIX)) {
    throw new Error(`Compact packet must start with "${COMPACT_PACKET_PREFIX}".`);
  }
  const body = cleaned.slice(COMPACT_PACKET_PREFIX.length);
  const bytes = decodeBase64Dual(body);
  if (bytes.length !== 95 && bytes.length !== 97 && bytes.length !== 100) {
    throw new Error(`Unexpected compact packet byte length ${bytes.length}.`);
  }

  const flags = bytes[0] ?? 0;
  const version = (flags >> 5) & 0x07;
  if (version !== COMPACT_PACKET_VERSION) {
    throw new Error(`Unsupported compact packet version ${version}.`);
  }
  const vaultCode = (flags >> 3) & 0x03;
  const vault = CODE_TO_VAULT[vaultCode]!;
  const isSplit = (flags & 0x04) !== 0;
  const relayerPinned = (flags & 0x02) !== 0;
  const isExactFee = (flags & 0x01) !== 0;

  const expectedLen = !isSplit ? 95 : isExactFee ? 100 : 97;
  if (bytes.length !== expectedLen) {
    throw new Error(
      `Compact packet length (${bytes.length} B) does not match header flags (expected ${expectedLen} B).`,
    );
  }

  const expectedCrc = crc16CcittFalse(bytes, bytes.length - 2);
  const actualCrc = ((bytes[bytes.length - 2] ?? 0) << 8) | (bytes[bytes.length - 1] ?? 0);
  if (expectedCrc !== actualCrc) {
    throw new Error('Compact packet CRC-16 checksum mismatch.');
  }

  const slipId = readUint32BE(bytes, 1);
  if (slipId <= 0n) {
    throw new Error('Compact packet slipId cannot be zero.');
  }
  const recipient = getAddress(bytesToPrefixedHex(bytes.subarray(5, 25)));

  let cursor = 25;
  let carrierFeeBps: number | undefined;
  let exactCarrierMantissa: number | undefined;
  let exactCarrierExp10: number | undefined;
  let exactCarrierFee: bigint | undefined;

  if (isSplit) {
    if (isExactFee) {
      exactCarrierMantissa = Number(readUint32BE(bytes, cursor));
      exactCarrierExp10 = bytes[cursor + 4] ?? 0;
      if (exactCarrierExp10 > 18) {
        throw new Error(`Compact packet fee exponent ${exactCarrierExp10} exceeds 18.`);
      }
      exactCarrierFee = BigInt(exactCarrierMantissa) * 10n ** BigInt(exactCarrierExp10);
      cursor += 5;
    } else {
      carrierFeeBps = (((bytes[cursor] ?? 0) << 8) | (bytes[cursor + 1] ?? 0)) >>> 0;
      if (carrierFeeBps === 0 || carrierFeeBps > 10_000) {
        throw new Error(`Invalid compact packet carrierFeeBps ${carrierFeeBps}.`);
      }
      cursor += 2;
    }
  }

  const deadline = readUint32BE(bytes, cursor);
  cursor += 4;
  const compactSig = bytes.subarray(cursor, cursor + 64);
  const sig65 = unpackEip2098Signature(compactSig);

  return {
    version,
    vault,
    mode: isSplit ? 'carrier-split' : 'cash',
    relayerPinned,
    feeFormat: isExactFee ? 'exact' : 'bps',
    slipId,
    recipient,
    ...(carrierFeeBps !== undefined ? { carrierFeeBps } : {}),
    ...(exactCarrierMantissa !== undefined ? { exactCarrierMantissa } : {}),
    ...(exactCarrierExp10 !== undefined ? { exactCarrierExp10 } : {}),
    ...(exactCarrierFee !== undefined ? { exactCarrierFee } : {}),
    deadline,
    sig2098: bytesToPrefixedHex(compactSig),
    sig65,
    crc16: actualCrc,
    lengthBytes: bytes.length,
  };
}

export async function reconstructCompactPacketCall(
  packetInput: string | DecodedCompactPacket,
  ctx: ReconstructCompactPacketContext,
): Promise<ReconstructedCompactPacketCall> {
  const packet =
    typeof packetInput === 'string' ? decodeCompactPacket(packetInput) : packetInput;
  const chainId = ctx.chainId ?? BASE_CHAIN_ID;
  const target = ctx.vaultAddress ? getAddress(ctx.vaultAddress) : vaultAddress(packet.vault);
  const vaultDomainTarget = ctx.vaultAddress ? target : packet.vault;
  const slipNonce = BigInt(ctx.slipNonce);

  if (packet.mode === 'cash') {
    const relayer = packet.relayerPinned
      ? getAddress(ctx.relayer ?? (() => {
          throw new Error('Pinned relayer address required to reconstruct cash packet.');
        })())
      : ZERO_ADDRESS;
    const td = buildCashPermitTypedData({
      slipId: packet.slipId,
      recipient: packet.recipient,
      relayer,
      nonce: slipNonce,
      deadline: packet.deadline,
      vault: vaultDomainTarget,
      domainVersion: ctx.domainVersion,
      chainId,
    });
    const recovered = getAddress(
      await recoverAddress({ hash: td.digest, signature: packet.sig65 }),
    );
    if (
      ctx.expectedClaimSigner &&
      recovered.toLowerCase() !== getAddress(ctx.expectedClaimSigner).toLowerCase()
    ) {
      throw new Error(
        `Compact cash packet signer mismatch: expected ${getAddress(ctx.expectedClaimSigner)}, got ${recovered}.`,
      );
    }

    const calldata = encodeFunctionData({
      abi: CRYPTO_SLIP_VAULT_V32_ABI,
      functionName: 'cashWithPermit',
      args: [packet.slipId, packet.recipient, relayer, packet.deadline, packet.sig65],
    });

    return {
      to: target,
      calldata,
      value: 0n,
      chainId,
      vault: packet.vault,
      slipId: packet.slipId,
      mode: 'cash',
      functionName: 'cashWithPermit',
      recipient: packet.recipient,
      relayer,
      deadline: packet.deadline,
      digest: td.digest,
      sig65: packet.sig65,
      recoveredClaimSigner: recovered,
    };
  }

  if (ctx.slipAmount === undefined) {
    throw new Error('slipAmount is required to reconstruct a carrier-split compact packet.');
  }
  if (!ctx.carrierAddress) {
    throw new Error('carrierAddress is required to reconstruct a carrier-split compact packet.');
  }
  const slipAmount = BigInt(ctx.slipAmount);
  const carrier = getAddress(ctx.carrierAddress);
  const carrierFee =
    packet.feeFormat === 'exact'
      ? (packet.exactCarrierFee ?? 0n)
      : (slipAmount * BigInt(packet.carrierFeeBps ?? 0)) / 10_000n;
  if (carrierFee <= 0n || carrierFee >= slipAmount) {
    throw new Error(`Computed carrier fee ${carrierFee} is invalid for slipAmount ${slipAmount}.`);
  }
  const paymentAmount = slipAmount - carrierFee;
  const relayer = packet.relayerPinned
    ? getAddress(ctx.relayer ?? carrier)
    : ZERO_ADDRESS;

  const td = buildSplitPermitTypedData({
    slipId: packet.slipId,
    paymentAmount,
    merchant: packet.recipient,
    changeReceiver: carrier,
    newChangeSigner: carrier,
    relayer,
    nonce: slipNonce,
    deadline: packet.deadline,
    vault: vaultDomainTarget,
    domainVersion: ctx.domainVersion,
    chainId,
  });

  const recovered = getAddress(
    await recoverAddress({ hash: td.digest, signature: packet.sig65 }),
  );
  if (
    ctx.expectedClaimSigner &&
    recovered.toLowerCase() !== getAddress(ctx.expectedClaimSigner).toLowerCase()
  ) {
    throw new Error(
      `Compact carrier-split packet signer mismatch: expected ${getAddress(ctx.expectedClaimSigner)}, got ${recovered}.`,
    );
  }

  const calldata = encodeFunctionData({
    abi: CRYPTO_SLIP_VAULT_V32_ABI,
    functionName: 'splitAndPayWithPermit',
    args: [
      packet.slipId,
      paymentAmount,
      packet.recipient,
      carrier,
      carrier,
      relayer,
      packet.deadline,
      packet.sig65,
    ],
  });

  return {
    to: VAULTS[packet.vault]?.address && !ctx.vaultAddress ? VAULTS[packet.vault].address : target,
    calldata,
    value: 0n,
    chainId,
    vault: packet.vault,
    slipId: packet.slipId,
    mode: 'carrier-split',
    functionName: 'splitAndPayWithPermit',
    recipient: packet.recipient,
    relayer,
    deadline: packet.deadline,
    digest: td.digest,
    sig65: packet.sig65,
    recoveredClaimSigner: recovered,
    paymentAmount,
    carrierFee,
  };
}
