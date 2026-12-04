import { sha256 } from '@noble/hashes/sha256';
import {
  bytesToBigInt,
  bytesToHex,
  concatBytes,
  createPublicClient,
  createWalletClient,
  defineChain,
  encodeFunctionData,
  getAddress,
  http,
  stringToBytes,
  type Address,
  type Chain,
  type Hex,
} from 'viem';
import { privateKeyToAccount, privateKeyToAddress } from 'viem/accounts';
import { base, mainnet } from 'viem/chains';
import { CRYPTO_SLIP_VAULT_V32_ABI } from './abi.js';
import {
  BASE_CHAIN_ID,
  BASE_L1_OPTIMISM_PORTAL_ADDRESS,
  DEFAULT_BASE_RPC_URLS,
  DEFAULT_L1_FORCED_DEADLINE_SECONDS,
  DEFAULT_L1_FORCED_GAS_LIMIT,
  DEFAULT_L1_RPC_URLS,
  ETHEREUM_L1_CHAIN_ID,
  ISSUE_VAULT,
  VAULTS,
  ZERO_ADDRESS,
  isV32ProtocolVault,
  minSlipAmount,
  resolveAssetMetadata,
  vaultAddress,
  type VaultTag,
} from './constants.js';
import { deriveCodeWallet, parseSlipUrl, type ParsedSlipUrl } from './link.js';
import {
  executeViaCircleUsdcPaymaster,
  type BaseCompatiblePublicClient,
} from './paymaster.js';
import {
  MAX_KEPT_SLIP_HOPS,
  createSlipSignerFromKey,
  deriveKeptSlipHopKey,
  deriveKeptSlipKey,
  deriveKeptSlipNonceKey,
  signCashPermit,
  signSplitPermit,
} from './permits.js';

const SECP256K1_ORDER =
  0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const SHARE_VERSION_2OF3 = 1;
const SHARE_VERSION_3OF5 = 2;
const SHARE_PAYLOAD_BYTES = 35;
const SHARE_BODY_CHARS = 56;
const MIN_L1_DEADLINE_WINDOW_SECONDS = 86_400n;
const DEFAULT_PERMIT_TTL_SECONDS = 3600n;

export const OPTIMISM_PORTAL_ABI = [
  {
    type: 'function',
    name: 'depositTransaction',
    stateMutability: 'payable',
    inputs: [
      { name: '_to', type: 'address' },
      { name: '_value', type: 'uint256' },
      { name: '_gasLimit', type: 'uint64' },
      { name: '_isCreation', type: 'bool' },
      { name: '_data', type: 'bytes' },
    ],
    outputs: [],
  },
] as const;

export type EscapeExecutionMode =
  | 'direct'
  | 'paymaster'
  | 'carrier-split'
  | 'l1-force'
  | 'refund';

export type RecoveryShareScheme = 'CS23' | 'CS35';

export interface ParsedRecoveryShare {
  scheme: RecoveryShareScheme;
  version: 1 | 2;
  threshold: 2 | 3;
  total: 3 | 5;
  index: 1 | 2 | 3 | 4 | 5;
  data: Uint8Array;
  normalized: string;
}

function gfMul(a: number, b: number): number {
  let p = 0;
  let x = a & 0xff;
  let y = b & 0xff;
  for (let i = 0; i < 8; i++) {
    if (y & 1) p ^= x;
    const hi = x & 0x80;
    x = (x << 1) & 0xff;
    if (hi) x ^= 0x1b;
    y >>= 1;
  }
  return p;
}

function gfInv(a: number): number {
  if ((a & 0xff) === 0) {
    throw new Error('Backup part index cannot be zero.');
  }
  let res = 1;
  let b = a & 0xff;
  let e = 254;
  while (e > 0) {
    if (e & 1) res = gfMul(res, b);
    b = gfMul(b, b);
    e >>= 1;
  }
  return res;
}

function crc16Ccitt(bytes: Uint8Array, len: number): number {
  let crc = 0xffff;
  for (let i = 0; i < len; i++) {
    crc ^= ((bytes[i] ?? 0) & 0xff) << 8;
    for (let j = 0; j < 8; j++) {
      crc = (crc & 0x8000) !== 0 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
    }
  }
  return crc;
}

function encodeCrockfordExact(bytes: Uint8Array): string {
  let out = '';
  let buffer = 0;
  let bits = 0;
  for (let i = 0; i < bytes.length; i++) {
    buffer = (buffer << 8) | (bytes[i] ?? 0);
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += CROCKFORD[(buffer >> bits) & 31] ?? '';
    }
  }
  if (bits !== 0) {
    throw new Error('Unexpected backup part framing.');
  }
  return out;
}

function decodeCrockfordExact(chars: string, expectedBytes: number): Uint8Array | null {
  if (chars.length * 5 !== expectedBytes * 8) return null;
  const out = new Uint8Array(expectedBytes);
  let buffer = 0;
  let bits = 0;
  let idx = 0;
  for (let i = 0; i < chars.length; i++) {
    const val = CROCKFORD.indexOf(chars[i] ?? '');
    if (val < 0) return null;
    buffer = (buffer << 5) | val;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out[idx++] = (buffer >> bits) & 0xff;
      buffer &= (1 << bits) - 1;
    }
  }
  return idx === expectedBytes && bits === 0 ? out : null;
}

function normalizeShareBody(raw: string): string {
  return (raw || '')
    .toUpperCase()
    .replace(/[\s-]/g, '')
    .replace(/O/g, '0')
    .replace(/[IL]/g, '1')
    .replace(/U/g, 'V');
}

export function assertStrictEip55Address(raw: string): Address {
  const trimmed = String(raw || '').trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(trimmed)) {
    throw new Error('Wallet or contract address must be 0x followed by 40 hexadecimal characters.');
  }
  const checksummed = getAddress(trimmed);
  const hexBody = trimmed.slice(2);
  const hasLower = /[a-f]/.test(hexBody);
  const hasUpper = /[A-F]/.test(hexBody);
  if (hasLower && hasUpper && trimmed !== checksummed) {
    throw new Error('Mixed-case address failed EIP-55 checksum verification. Check every character.');
  }
  return checksummed;
}

function getRandomEntropyBytes(extraEntropy?: string): Uint8Array {
  const osRand = new Uint8Array(32);
  if (typeof globalThis.crypto !== 'undefined' && typeof globalThis.crypto.getRandomValues === 'function') {
    globalThis.crypto.getRandomValues(osRand);
  } else {
    throw new Error('WebCrypto getRandomValues is unavailable in this runtime.');
  }
  const cleanExtra = (extraEntropy ?? '').trim();
  if (!cleanExtra) return osRand;
  try {
    return Uint8Array.from(sha256(concatBytes([osRand, stringToBytes(cleanExtra)])));
  } finally {
    osRand.fill(0);
  }
}

/**
 * Generates a fresh secp256k1 private key by mixing WebCrypto randomness with optional user entropy via SHA-256.
 */
export function generateEntropyKey(extraEntropy?: string): Hex {
  const cleanExtra = (extraEntropy ?? '').trim();
  for (let attempt = 0; attempt < 16; attempt++) {
    const entropy = getRandomEntropyBytes(cleanExtra ? `${cleanExtra}:${attempt}` : undefined);
    try {
      const scalar = bytesToBigInt(entropy);
      if (scalar > 0n && scalar < SECP256K1_ORDER) {
        return bytesToHex(entropy);
      }
    } finally {
      entropy.fill(0);
    }
  }
  throw new Error('Could not derive a valid secp256k1 key.');
}

function resolveEscapeChain(chainId: number, rpcUrl?: string): Chain {
  if (chainId === BASE_CHAIN_ID && !rpcUrl) return base;
  if (chainId === ETHEREUM_L1_CHAIN_ID && !rpcUrl) return mainnet;
  const effectiveRpc =
    rpcUrl ??
    (chainId === ETHEREUM_L1_CHAIN_ID ? DEFAULT_L1_RPC_URLS[0] : DEFAULT_BASE_RPC_URLS[0]);
  return defineChain({
    id: chainId,
    name: chainId === ETHEREUM_L1_CHAIN_ID ? 'Ethereum' : chainId === BASE_CHAIN_ID ? 'Base' : `Chain ${chainId}`,
    nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
    rpcUrls: { default: { http: [effectiveRpc] } },
  });
}

function parseHexKeyToBytes(privateKeyHex: string): Uint8Array {
  const clean = (privateKeyHex || '').trim().replace(/^0x/i, '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) {
    throw new Error('Expected a valid 32-byte hexadecimal signing key.');
  }
  const scalar = BigInt(`0x${clean}`);
  if (scalar <= 0n || scalar >= SECP256K1_ORDER) {
    throw new Error('Signing key scalar is outside the valid secp256k1 range.');
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function normalizeValidPrivateKey(raw: string): Hex {
  const clean = (raw || '').trim().replace(/^0x/i, '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) {
    throw new Error('Expected a valid 32-byte hexadecimal signing key.');
  }
  const scalar = BigInt(`0x${clean}`);
  if (scalar <= 0n || scalar >= SECP256K1_ORDER) {
    throw new Error('Signing key scalar is outside the valid secp256k1 range.');
  }
  return `0x${clean}` as Hex;
}

function parseArbitraryBytes32Hex(rawHex: string): Uint8Array {
  const clean = (rawHex || '').trim().replace(/^0x/i, '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) {
    throw new Error('Expected a valid 32-byte hexadecimal secret.');
  }
  const out = new Uint8Array(32);
  let nonZero = false;
  for (let i = 0; i < 32; i++) {
    const b = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    if (b !== 0) nonZero = true;
    out[i] = b;
  }
  if (!nonZero) {
    out.fill(0);
    throw new Error('Secret seed cannot be all zeros.');
  }
  return out;
}

function bytesToPrefixedHex(bytes: Uint8Array): Hex {
  let hex = '0x';
  for (let i = 0; i < bytes.length; i++) {
    hex += (bytes[i] ?? 0).toString(16).padStart(2, '0');
  }
  return hex as Hex;
}

function formatShareToken(
  scheme: RecoveryShareScheme,
  index: 1 | 2 | 3 | 4 | 5,
  bodyChars: string,
): string {
  const groups = bodyChars.match(/.{1,4}/g) || [bodyChars];
  return `${scheme}-${index}-${groups.join('-')}`;
}

function splitSecretBytesInternal(
  secret: Uint8Array,
  scheme: RecoveryShareScheme,
  randomCoeffs?: Uint8Array,
  extraEntropy?: string,
): string[] {
  const is3of5 = scheme === 'CS35';
  const version = is3of5 ? SHARE_VERSION_3OF5 : SHARE_VERSION_2OF3;
  const total = is3of5 ? 5 : 3;
  const coeffBytes = is3of5 ? 64 : 32;
  const coeffs = new Uint8Array(coeffBytes);
  try {
    if (randomCoeffs) {
      if (randomCoeffs.length !== coeffBytes) {
        throw new Error(`Backup split (${scheme}) requires ${coeffBytes} random bytes.`);
      }
      coeffs.set(randomCoeffs);
    } else {
      const c1 = getRandomEntropyBytes(extraEntropy ? `${extraEntropy}:c1` : undefined);
      coeffs.set(c1, 0);
      c1.fill(0);
      if (is3of5) {
        const c2 = getRandomEntropyBytes(extraEntropy ? `${extraEntropy}:c2` : undefined);
        coeffs.set(c2, 32);
        c2.fill(0);
      }
    }

    const c1View = coeffs.subarray(0, 32);
    const c2View = is3of5 ? coeffs.subarray(32, 64) : null;
    const shares: string[] = [];
    for (let x = 1; x <= total; x++) {
      const x2 = is3of5 ? gfMul(x, x) : 0;
      const payload = new Uint8Array(SHARE_PAYLOAD_BYTES);
      try {
        payload[0] = (version << 4) | x;
        for (let i = 0; i < 32; i++) {
          let val = (secret[i] ?? 0) ^ gfMul(c1View[i] ?? 0, x);
          if (c2View) {
            val ^= gfMul(c2View[i] ?? 0, x2);
          }
          payload[1 + i] = val;
        }
        const crc = crc16Ccitt(payload, 33);
        payload[33] = (crc >> 8) & 0xff;
        payload[34] = crc & 0xff;
        shares.push(
          formatShareToken(
            scheme,
            x as 1 | 2 | 3 | 4 | 5,
            encodeCrockfordExact(payload),
          ),
        );
      } finally {
        payload.fill(0);
      }
    }
    return shares;
  } finally {
    secret.fill(0);
    coeffs.fill(0);
  }
}

/**
 * Splits a 32-byte secp256k1 key into 3 threshold shares (`CS23-1-...`, `CS23-2-...`, `CS23-3-...`) over GF(256).
 * Byte-for-byte compatible with `client/src/lib/recoverySplit.ts`.
 */
export function splitRecoveryKey2of3(
  privateKeyHex: string,
  randomCoeff?: Uint8Array,
  extraEntropy?: string,
): [string, string, string] {
  const secret = parseHexKeyToBytes(privateKeyHex);
  const shares = splitSecretBytesInternal(secret, 'CS23', randomCoeff, extraEntropy);
  return [shares[0] ?? '', shares[1] ?? '', shares[2] ?? ''];
}

/**
 * Splits a 32-byte secp256k1 key into 5 threshold `3-of-5` shares (`CS35-1-...` .. `CS35-5-...`) over GF(256).
 */
export function splitRecoveryKey3of5(
  privateKeyHex: string,
  randomCoeffs64?: Uint8Array,
  extraEntropy?: string,
): [string, string, string, string, string] {
  const secret = parseHexKeyToBytes(privateKeyHex);
  const shares = splitSecretBytesInternal(secret, 'CS35', randomCoeffs64, extraEntropy);
  return [shares[0] ?? '', shares[1] ?? '', shares[2] ?? '', shares[3] ?? '', shares[4] ?? ''];
}

/**
 * Splits any arbitrary non-zero 32-byte secret (e.g. cold-reserve / WOTS+ master seed) into `CS23` shares.
 */
export function splitSecretBytes32ToShares2of3(
  seedHex: string,
  randomCoeff32?: Uint8Array,
  extraEntropy?: string,
): [string, string, string] {
  const secret = parseArbitraryBytes32Hex(seedHex);
  const shares = splitSecretBytesInternal(secret, 'CS23', randomCoeff32, extraEntropy);
  return [shares[0] ?? '', shares[1] ?? '', shares[2] ?? ''];
}

/**
 * Splits any arbitrary non-zero 32-byte secret (e.g. cold-reserve / WOTS+ master seed) into `CS35` shares.
 */
export function splitSecretBytes32ToShares3of5(
  seedHex: string,
  randomCoeffs64?: Uint8Array,
  extraEntropy?: string,
): [string, string, string, string, string] {
  const secret = parseArbitraryBytes32Hex(seedHex);
  const shares = splitSecretBytesInternal(secret, 'CS35', randomCoeffs64, extraEntropy);
  return [shares[0] ?? '', shares[1] ?? '', shares[2] ?? '', shares[3] ?? '', shares[4] ?? ''];
}

export function splitSecretBytes32ToShares(
  seedHex: string,
  scheme: RecoveryShareScheme = 'CS23',
  extraEntropy?: string,
  randomCoeffs?: Uint8Array,
): string[] {
  const secret = parseArbitraryBytes32Hex(seedHex);
  return splitSecretBytesInternal(secret, scheme, randomCoeffs, extraEntropy);
}

export function parseRecoveryShare(raw: string): ParsedRecoveryShare | null {
  const upper = normalizeShareBody(raw);
  const m = /^(CS23|CS35)([1-5])([0-9A-HJ-KM-NP-TV-Z]+)$/.exec(upper);
  if (!m) return null;
  const scheme = m[1] as RecoveryShareScheme;
  const declaredIdx = Number(m[2]) as 1 | 2 | 3 | 4 | 5;
  const maxIndex = scheme === 'CS35' ? 5 : 3;
  if (declaredIdx < 1 || declaredIdx > maxIndex) return null;
  const expectedVersion = scheme === 'CS35' ? SHARE_VERSION_3OF5 : SHARE_VERSION_2OF3;
  const body = m[3] ?? '';
  if (body.length !== SHARE_BODY_CHARS) return null;
  const payload = decodeCrockfordExact(body, SHARE_PAYLOAD_BYTES);
  if (!payload) return null;
  const version = ((payload[0] ?? 0) >> 4) & 0x0f;
  const encodedIdx = (payload[0] ?? 0) & 0x0f;
  if (version !== expectedVersion || encodedIdx !== declaredIdx) {
    payload.fill(0);
    return null;
  }
  const expectedCrc = ((payload[33] ?? 0) << 8) | (payload[34] ?? 0);
  const actualCrc = crc16Ccitt(payload, 33);
  if (expectedCrc !== actualCrc) {
    payload.fill(0);
    return null;
  }
  const data = payload.slice(1, 33);
  payload.fill(0);
  return {
    scheme,
    version: version as 1 | 2,
    threshold: scheme === 'CS35' ? 3 : 2,
    total: scheme === 'CS35' ? 5 : 3,
    index: declaredIdx,
    data,
    normalized: formatShareToken(scheme, declaredIdx, body),
  };
}

export function extractRecoveryShares(text: string): string[] {
  const raw = (text || '').trim();
  if (!raw) return [];
  const re = /(CS23|CS35)[\s-]*([1-5])[\s-]*((?:[0-9A-Za-z][\s-]*){56})/gi;
  const tokens: string[] = [];
  let match: RegExpExecArray | null;
  while ((match = re.exec(raw)) !== null) {
    const scheme = (match[1] ?? '').toUpperCase();
    const maxDigit = scheme === 'CS35' ? 5 : 3;
    const body = normalizeShareBody(`${match[2] ?? ''}${match[3] ?? ''}`);
    const idx = Number(body[0] ?? '0');
    if (idx >= 1 && idx <= maxDigit && /^[1-5][0-9A-HJ-KM-NP-TV-Z]{56}$/.test(body)) {
      tokens.push(`${scheme}-${body[0]}-${body.slice(1)}`);
    }
  }
  if (tokens.length > 0) return tokens;
  for (const line of raw.split(/[\r\n,;]+/)) {
    const clean = normalizeShareBody(line);
    const lm = /^(CS23|CS35)([1-5])([0-9A-HJ-KM-NP-TV-Z]{56})$/.exec(clean);
    if (lm) {
      const scheme = lm[1]!;
      const idx = Number(lm[2]!);
      if (idx >= 1 && idx <= (scheme === 'CS35' ? 5 : 3)) {
        tokens.push(`${scheme}-${lm[2]}-${lm[3]}`);
      }
    }
  }
  return tokens;
}

function interpolateLagrangeAtZero(points: readonly ParsedRecoveryShare[]): Uint8Array {
  const k = points.length;
  const weights = new Uint8Array(k);
  try {
    for (let j = 0; j < k; j++) {
      let num = 1;
      let den = 1;
      const xj = points[j]!.index;
      for (let m = 0; m < k; m++) {
        if (m === j) continue;
        const xm = points[m]!.index;
        num = gfMul(num, xm);
        den = gfMul(den, xm ^ xj);
      }
      weights[j] = gfMul(num, gfInv(den));
    }
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
      let acc = 0;
      for (let j = 0; j < k; j++) {
        acc ^= gfMul(points[j]!.data[i] ?? 0, weights[j] ?? 0);
      }
      out[i] = acc;
    }
    return out;
  } finally {
    weights.fill(0);
  }
}

function bytesEqual32(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== 32 || b.length !== 32) return false;
  let diff = 0;
  for (let i = 0; i < 32; i++) diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  return diff === 0;
}

/**
 * Reconstructs an arbitrary 32-byte secret (ECDSA key or WOTS+ / cold-reserve seed) from
 * `2-of-3` (`CS23`) or `3-of-5` (`CS35`) backup shares via GF(256) Lagrange interpolation.
 * Enforces scheme homogeneity and cross-validates consistency when extra shares are supplied.
 */
export function combineSharesToBytes32(sharesInput: readonly string[] | string): Hex {
  const tokens =
    typeof sharesInput === 'string'
      ? extractRecoveryShares(sharesInput)
      : sharesInput.flatMap((entry) => {
          const found = extractRecoveryShares(entry);
          return found.length > 0 ? found : [entry];
        });
  const parsed: ParsedRecoveryShare[] = [];
  const byIndex = new Map<number, ParsedRecoveryShare>();
  const secret = new Uint8Array(32);
  let activeScheme: RecoveryShareScheme | null = null;
  let requiredThreshold = 2;

  try {
    for (const raw of tokens) {
      const p = parseRecoveryShare(raw);
      if (!p) {
        throw new Error('One of the backup shares failed checksum or format validation.');
      }
      if (!activeScheme) {
        activeScheme = p.scheme;
        requiredThreshold = p.threshold;
      } else if (p.scheme !== activeScheme) {
        p.data.fill(0);
        throw new Error('Cannot mix 2-of-3 (CS23) and 3-of-5 (CS35) backup parts.');
      }
      const existing = byIndex.get(p.index);
      if (existing) {
        const same = bytesEqual32(existing.data, p.data);
        p.data.fill(0);
        if (!same) {
          throw new Error(`Conflicting duplicate backup part #${p.index} detected.`);
        }
        continue;
      }
      byIndex.set(p.index, p);
      parsed.push(p);
    }

    if (!activeScheme || parsed.length < requiredThreshold) {
      const need = activeScheme === 'CS35' ? 3 : 2;
      throw new Error(`At least ${need} distinct valid ${activeScheme ?? 'backup'} parts are required.`);
    }

    const baseSecret = interpolateLagrangeAtZero(parsed.slice(0, requiredThreshold));
    secret.set(baseSecret);
    baseSecret.fill(0);

    // Cross-validate any extra shares (> threshold) so mismatched cards from another wallet are caught immediately.
    for (let r = requiredThreshold; r < parsed.length; r++) {
      const candidate = interpolateLagrangeAtZero([...parsed.slice(0, requiredThreshold - 1), parsed[r]!]);
      const match = bytesEqual32(secret, candidate);
      candidate.fill(0);
      if (!match) {
        throw new Error('Backup parts do not belong to the same recovery secret.');
      }
    }

    let nonZero = false;
    for (let i = 0; i < 32; i++) {
      if ((secret[i] ?? 0) !== 0) {
        nonZero = true;
        break;
      }
    }
    if (!nonZero) {
      throw new Error('Reconstructed backup secret cannot be all zeros.');
    }
    return bytesToPrefixedHex(secret);
  } finally {
    secret.fill(0);
    for (const item of parsed) item.data.fill(0);
  }
}

export function combineRecoveryShares(sharesInput: readonly string[] | string): Hex {
  const hex = combineSharesToBytes32(sharesInput);
  return normalizeValidPrivateKey(hex);
}

export interface ResolveEscapeKeyInput {
  link?: string;
  code?: string;
  codeSalt?: string;
  shares?: readonly string[];
  claimKey?: Hex | string;
}

export interface ResolvedEscapeKey {
  privateKey: Hex;
  address: Address;
  source: 'link-key' | 'claim-key' | 'code' | 'shares';
  parsedLink: ParsedSlipUrl | null;
}

/**
 * Resolves the active signing key from a slip URL, 12-char claim code + salt,
 * raw hexadecimal key, or `2-of-3` `CS23` threshold shares.
 */
export async function resolveEscapeClaimKey(
  input: ResolveEscapeKeyInput,
): Promise<ResolvedEscapeKey> {
  const parsedLink = input.link ? parseSlipUrl(input.link) : null;

  if (input.claimKey) {
    const pk = normalizeValidPrivateKey(input.claimKey);
    return {
      privateKey: pk,
      address: privateKeyToAddress(pk),
      source: 'claim-key',
      parsedLink,
    };
  }

  if (input.shares && input.shares.length > 0) {
    const flattened = input.shares.flatMap((entry) => {
      const extracted = extractRecoveryShares(entry);
      return extracted.length > 0 ? extracted : [entry];
    });
    const pk = combineRecoveryShares(flattened);
    return {
      privateKey: pk,
      address: privateKeyToAddress(pk),
      source: 'shares',
      parsedLink,
    };
  }

  const effectiveCode = input.code ?? parsedLink?.claimCode;
  const effectiveSalt = input.codeSalt ?? parsedLink?.codeSalt;
  if (effectiveCode) {
    if (!effectiveSalt) {
      throw new Error('A 32-hex code salt (from the slip link) is required to derive a claim-code key.');
    }
    const derived = await deriveCodeWallet(effectiveCode, effectiveSalt);
    return {
      privateKey: derived.privateKey,
      address: derived.address,
      source: 'code',
      parsedLink,
    };
  }

  if (parsedLink?.claimKey) {
    const pk = normalizeValidPrivateKey(parsedLink.claimKey);
    return {
      privateKey: pk,
      address: privateKeyToAddress(pk),
      source: 'link-key',
      parsedLink,
    };
  }

  if (parsedLink?.claimKeyPrefix) {
    throw new Error('Link carries a split secret prefix only; pass the complete private key or 2-of-3 shares.');
  }

  throw new Error('Provide a slip link with fragment secret, claim code, claim key, or 2-of-3 CS23 shares.');
}

export interface OnChainEscapeSlipState {
  vault: VaultTag;
  vaultAddress: Address;
  slipId: bigint;
  asset: Address;
  amount: bigint;
  createdAt: bigint;
  cancelLockedUntil: bigint;
  creator: Address;
  claimSigner: Address;
  status: number;
  nonce: bigint;
}

export async function readOnChainSlipForEscape(params: {
  slipId: bigint | number | string;
  vault?: VaultTag;
  vaultAddress?: Address | string;
  chainId?: number;
  publicClient?: BaseCompatiblePublicClient;
  rpcUrl?: string;
}): Promise<OnChainEscapeSlipState> {
  const vault = params.vault ?? ISSUE_VAULT;
  const slipId = BigInt(params.slipId);
  const vAddr = params.vaultAddress
    ? assertStrictEip55Address(params.vaultAddress)
    : vaultAddress(vault);
  const chainId = params.chainId ?? BASE_CHAIN_ID;
  const client =
    params.publicClient ??
    createPublicClient({
      chain: resolveEscapeChain(chainId, params.rpcUrl),
      transport: http(
        params.rpcUrl ??
          (chainId === ETHEREUM_L1_CHAIN_ID ? DEFAULT_L1_RPC_URLS[0] : DEFAULT_BASE_RPC_URLS[0]),
      ),
    });

  // Strictly single-slip reads only (zero totalSlips() enumeration)
  const [slipTuple, nonce] = await Promise.all([
    client.readContract({
      address: vAddr,
      abi: CRYPTO_SLIP_VAULT_V32_ABI,
      functionName: 'slips',
      args: [slipId],
    }),
    client.readContract({
      address: vAddr,
      abi: CRYPTO_SLIP_VAULT_V32_ABI,
      functionName: 'nonces',
      args: [slipId],
    }),
  ]);

  const tuple = slipTuple as readonly [Address, bigint, number | bigint, number | bigint, Address, Address, number | bigint];
  return {
    vault,
    vaultAddress: vAddr,
    slipId,
    asset: getAddress(tuple[0]),
    amount: BigInt(tuple[1]),
    createdAt: BigInt(tuple[2]),
    cancelLockedUntil: isV32ProtocolVault(vault) ? BigInt(tuple[3]) : 0n,
    creator: getAddress(tuple[4]),
    claimSigner: getAddress(tuple[5]),
    status: Number(tuple[6]),
    nonce: BigInt(nonce as bigint | number),
  };
}

export interface BuildDirectEscapeCallInput {
  slipId: bigint | number | string;
  recipient: Address | string;
  claimKey: Hex | string;
  nonce: bigint | number | string;
  deadline: bigint | number | string;
  vault?: VaultTag;
  vaultAddress?: Address | string;
  domainVersion?: '2' | '3';
  relayer?: Address | string;
  chainId?: number;
}

export interface BuiltVaultCall {
  to: Address;
  calldata: Hex;
  value: bigint;
  chainId: number;
  vault: VaultTag;
  slipId: bigint;
  deadline: bigint;
}

/**
 * Signs an open or relayer-bound `CashPermit` and encodes `cashWithPermit` calldata
 * across canonical Base vaults (`v33`, `v32`, `v3`, `v2`) or custom `vaultAddress` / `chainId`.
 */
export async function buildDirectEscapeCall(
  input: BuildDirectEscapeCallInput,
): Promise<BuiltVaultCall & { recipient: Address; relayer: Address; signature: Hex; digest: Hex }> {
  const vault = input.vault ?? ISSUE_VAULT;
  const customVault = input.vaultAddress ? assertStrictEip55Address(input.vaultAddress) : undefined;
  const slipId = BigInt(input.slipId);
  const recipient = assertStrictEip55Address(input.recipient);
  if (recipient.toLowerCase() === ZERO_ADDRESS) {
    throw new Error('Recipient address cannot be zero.');
  }
  const relayer = input.relayer ? assertStrictEip55Address(input.relayer) : ZERO_ADDRESS;
  const nonce = BigInt(input.nonce);
  const deadline = BigInt(input.deadline);
  const chainId = input.chainId ?? BASE_CHAIN_ID;
  const signer = createSlipSignerFromKey(normalizeValidPrivateKey(input.claimKey));

  const signed = await signCashPermit(signer, {
    slipId,
    recipient,
    relayer,
    nonce,
    deadline,
    vault: customVault ?? vault,
    domainVersion: input.domainVersion,
    chainId,
  });

  const calldata = encodeFunctionData({
    abi: CRYPTO_SLIP_VAULT_V32_ABI,
    functionName: 'cashWithPermit',
    args: [slipId, recipient, relayer, deadline, signed.signature],
  });

  return {
    to: customVault ?? VAULTS[vault].address,
    calldata,
    value: 0n,
    chainId,
    vault,
    slipId,
    deadline,
    recipient,
    relayer,
    signature: signed.signature,
    digest: signed.digest,
  };
}

/**
 * Encodes `refundSlip(uint256)` calldata for direct submission by the slip creator / beneficiary.
 */
export function buildDirectRefundCall(input: {
  slipId: bigint | number | string;
  vault?: VaultTag;
  vaultAddress?: Address | string;
  chainId?: number;
}): {
  to: Address;
  calldata: Hex;
  value: bigint;
  chainId: number;
  vault: VaultTag;
  slipId: bigint;
} {
  const vault = input.vault ?? ISSUE_VAULT;
  const target = input.vaultAddress
    ? assertStrictEip55Address(input.vaultAddress)
    : VAULTS[vault].address;
  const slipId = BigInt(input.slipId);
  const calldata = encodeFunctionData({
    abi: CRYPTO_SLIP_VAULT_V32_ABI,
    functionName: 'refundSlip',
    args: [slipId],
  });
  return {
    to: target,
    calldata,
    value: 0n,
    chainId: input.chainId ?? BASE_CHAIN_ID,
    vault,
    slipId,
  };
}

export interface BuildCarrierSplitEscapeInput {
  slipId: bigint | number | string;
  assetOrAddress: string;
  slipAmount: bigint | number | string;
  recipient: Address | string;
  carrier: Address | string;
  carrierFee: bigint | number | string;
  claimKey: Hex | string;
  nonce: bigint | number | string;
  deadline: bigint | number | string;
  vault?: VaultTag;
  vaultAddress?: Address | string;
  domainVersion?: '2' | '3';
  relayer?: Address | string;
  chainId?: number;
}

/**
 * Builds a single-tx carrier split exit for empty wallets (`0 ETH` and `$0` tokens):
 * sends `slipAmount - carrierFee` to `recipient` immediately and mints a change slip of
 * `carrierFee` controlled by `carrier` (`changeReceiver = carrier`, `newChangeSigner = carrier`).
 */
export async function buildCarrierSplitEscapeCall(
  input: BuildCarrierSplitEscapeInput,
): Promise<
  BuiltVaultCall & {
    recipient: Address;
    carrier: Address;
    relayer: Address;
    paymentAmount: bigint;
    carrierFee: bigint;
    signature: Hex;
    digest: Hex;
  }
> {
  const vault = input.vault ?? ISSUE_VAULT;
  const customVault = input.vaultAddress ? assertStrictEip55Address(input.vaultAddress) : undefined;
  const slipId = BigInt(input.slipId);
  const slipAmount = BigInt(input.slipAmount);
  const carrierFee = BigInt(input.carrierFee);
  const recipient = assertStrictEip55Address(input.recipient);
  const carrier = assertStrictEip55Address(input.carrier);
  if (recipient.toLowerCase() === ZERO_ADDRESS) {
    throw new Error('Recipient address cannot be zero.');
  }
  if (carrier.toLowerCase() === ZERO_ADDRESS) {
    throw new Error('Carrier address cannot be zero.');
  }

  const assetMeta = resolveAssetMetadata(input.assetOrAddress);
  const minimum = minSlipAmount(assetMeta.symbol, vault);
  if (carrierFee < minimum) {
    throw new Error(
      `Carrier change portion (${carrierFee}) must be at least ${minimum} (${assetMeta.humanMinimumV33}) on ${vault}.`,
    );
  }
  if (carrierFee >= slipAmount) {
    throw new Error('Carrier portion must be smaller than the slip amount.');
  }
  const paymentAmount = slipAmount - carrierFee;
  if (paymentAmount < minimum) {
    throw new Error(
      `Recipient payment (${paymentAmount}) after carrier split must be at least ${minimum} (${assetMeta.humanMinimumV33}) on ${vault}.`,
    );
  }

  const relayer = input.relayer ? assertStrictEip55Address(input.relayer) : ZERO_ADDRESS;
  const nonce = BigInt(input.nonce);
  const deadline = BigInt(input.deadline);
  const chainId = input.chainId ?? BASE_CHAIN_ID;
  const signer = createSlipSignerFromKey(normalizeValidPrivateKey(input.claimKey));

  const signed = await signSplitPermit(signer, {
    slipId,
    paymentAmount,
    merchant: recipient,
    changeReceiver: carrier,
    newChangeSigner: carrier,
    relayer,
    nonce,
    deadline,
    vault: customVault ?? vault,
    domainVersion: input.domainVersion,
    chainId,
  });

  const calldata = encodeFunctionData({
    abi: CRYPTO_SLIP_VAULT_V32_ABI,
    functionName: 'splitAndPayWithPermit',
    args: [
      slipId,
      paymentAmount,
      recipient,
      carrier,
      carrier,
      relayer,
      deadline,
      signed.signature,
    ],
  });

  return {
    to: customVault ?? VAULTS[vault].address,
    calldata,
    value: 0n,
    chainId,
    vault,
    slipId,
    deadline,
    recipient,
    carrier,
    relayer,
    paymentAmount,
    carrierFee,
    signature: signed.signature,
    digest: signed.digest,
  };
}

export interface BuildL1ForcedEscapeInput {
  l2Calldata: Hex;
  vault?: VaultTag;
  l2Target?: Address | string;
  value?: bigint;
  gasLimit?: bigint;
  deadline?: bigint | number | string;
  nowSeconds?: bigint | number;
  portalAddress?: Address | string;
}

/**
 * Wraps L2 vault calldata inside Ethereum L1 `OptimismPortalProxy.depositTransaction`
 * targeting canonical Base Mainnet portal `0x49048044D57e1C92A77f79988d21Fa8fAF74E97e`.
 */
export function buildL1ForcedEscapeDeposit(input: BuildL1ForcedEscapeInput): {
  chainId: number;
  portalAddress: Address;
  l2Target: Address;
  value: bigint;
  gasLimit: bigint;
  deadline: bigint;
  calldata: Hex;
} {
  const vault = input.vault ?? ISSUE_VAULT;
  const portalAddress = assertStrictEip55Address(
    input.portalAddress ?? BASE_L1_OPTIMISM_PORTAL_ADDRESS,
  );
  const l2Target = input.l2Target
    ? assertStrictEip55Address(input.l2Target)
    : VAULTS[vault].address;
  const value = input.value ?? 0n;
  const gasLimit = input.gasLimit ?? DEFAULT_L1_FORCED_GAS_LIMIT;
  if (gasLimit < 100_000n) {
    throw new Error('L1 forced inclusion gasLimit must be at least 100,000.');
  }
  const nowSec =
    input.nowSeconds !== undefined
      ? BigInt(input.nowSeconds)
      : BigInt(Math.floor(Date.now() / 1000));
  const deadline =
    input.deadline !== undefined
      ? BigInt(input.deadline)
      : nowSec + BigInt(DEFAULT_L1_FORCED_DEADLINE_SECONDS);
  if (deadline - nowSec < MIN_L1_DEADLINE_WINDOW_SECONDS) {
    throw new Error('L1 forced inclusion requires a permit deadline at least 24 hours ahead.');
  }

  const calldata = encodeFunctionData({
    abi: OPTIMISM_PORTAL_ABI,
    functionName: 'depositTransaction',
    args: [l2Target, value, gasLimit, false, input.l2Calldata],
  });

  return {
    chainId: ETHEREUM_L1_CHAIN_ID,
    portalAddress,
    l2Target,
    value,
    gasLimit,
    deadline,
    calldata,
  };
}

function tryDeriveKeptClaimKey(
  walletKey: Hex,
  vault: VaultTag,
  slipId: bigint,
  nonce: bigint,
  expectedClaimSigner: Address,
): { privateKey: Hex; address: Address } | null {
  const expected = expectedClaimSigner.toLowerCase();
  const candidates: Hex[] = [
    deriveKeptSlipNonceKey(walletKey, vault, slipId, nonce),
    deriveKeptSlipKey(walletKey, vault, slipId),
  ];
  for (let hop = 1; hop < MAX_KEPT_SLIP_HOPS; hop++) {
    candidates.push(deriveKeptSlipHopKey(walletKey, vault, slipId, hop));
  }
  for (const cand of candidates) {
    const addr = privateKeyToAddress(cand);
    if (addr.toLowerCase() === expected) {
      return { privateKey: cand, address: addr };
    }
  }
  return null;
}

export interface SignedEscapePacketV1 {
  format: 'cryptoslip-signed-escape-v1';
  version: 1;
  mode: EscapeExecutionMode;
  chainId: number;
  vault: VaultTag;
  vaultAddress: Address;
  slipId: string;
  to: Address;
  value: string;
  calldata: Hex;
  deadline: string;
  recipient?: Address;
  carrier?: Address;
  carrierFee?: string;
  paymentAmount?: string;
  claimAddress?: Address;
  l2Calldata?: Hex;
  l1GasLimit?: string;
  signedRawTx?: Hex;
}

const FORBIDDEN_PACKET_SECRET_FIELDS = [
  'privateKey',
  'claimKey',
  'gasKey',
  'paymasterKey',
  'carrierKey',
  'l1GasKey',
  'claimPrivateKey',
  'operatorPrivateKey',
  'shares',
  'claimCode',
  'mnemonic',
] as const;

/**
 * Validates and parses a `SignedEscapePacketV1` JSON object or string transferred from an offline
 * machine (Tails USB) to an online broadcast machine, refusing any packet that contains secret fields.
 */
export function parseSignedEscapePacket(raw: string | unknown): SignedEscapePacketV1 {
  const obj = typeof raw === 'string' ? (JSON.parse(raw) as unknown) : raw;
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
    throw new Error('Signed escape packet must be a JSON object.');
  }
  const rec = obj as Record<string, unknown>;
  for (const secretField of FORBIDDEN_PACKET_SECRET_FIELDS) {
    if (rec[secretField] !== undefined) {
      throw new Error(
        `Refusing signed escape packet containing sensitive key field "${secretField}".`,
      );
    }
  }
  if (rec.format !== 'cryptoslip-signed-escape-v1' || rec.version !== 1) {
    throw new Error('Unsupported signed escape packet format.');
  }
  const chainId = Number(rec.chainId);
  if (!Number.isInteger(chainId) || chainId <= 0) {
    throw new Error('Signed escape packet has an invalid chainId.');
  }
  const to = assertStrictEip55Address(String(rec.to ?? ''));
  const vaultAddr = assertStrictEip55Address(String(rec.vaultAddress ?? to));
  const calldata = String(rec.calldata ?? '');
  if (!/^0x[0-9a-fA-F]+$/.test(calldata)) {
    throw new Error('Signed escape packet has invalid calldata hex.');
  }
  const slipId = String(rec.slipId ?? '');
  const value = String(rec.value ?? '0');
  const deadline = String(rec.deadline ?? '0');
  if (!/^\d+$/.test(slipId) || !/^\d+$/.test(value) || !/^\d+$/.test(deadline)) {
    throw new Error('Signed escape packet has non-numeric slipId, value, or deadline.');
  }
  const mode = String(rec.mode ?? 'direct') as EscapeExecutionMode;
  if (!['direct', 'paymaster', 'carrier-split', 'l1-force', 'refund'].includes(mode)) {
    throw new Error(`Unsupported escape packet mode "${mode}".`);
  }
  const signedRawTx =
    typeof rec.signedRawTx === 'string' && rec.signedRawTx.length > 0 ? rec.signedRawTx : undefined;
  if (signedRawTx && !/^0x02[0-9a-fA-F]+$/.test(signedRawTx)) {
    throw new Error('Signed escape packet contains malformed EIP-1559 raw transaction.');
  }
  const vault = String(rec.vault ?? ISSUE_VAULT) as VaultTag;
  return {
    format: 'cryptoslip-signed-escape-v1',
    version: 1,
    mode,
    chainId,
    vault,
    vaultAddress: vaultAddr,
    slipId,
    to,
    value,
    calldata: calldata as Hex,
    deadline,
    ...(typeof rec.recipient === 'string' ? { recipient: assertStrictEip55Address(rec.recipient) } : {}),
    ...(typeof rec.carrier === 'string' ? { carrier: assertStrictEip55Address(rec.carrier) } : {}),
    ...(typeof rec.carrierFee === 'string' ? { carrierFee: rec.carrierFee } : {}),
    ...(typeof rec.paymentAmount === 'string' ? { paymentAmount: rec.paymentAmount } : {}),
    ...(typeof rec.claimAddress === 'string' ? { claimAddress: assertStrictEip55Address(rec.claimAddress) } : {}),
    ...(typeof rec.l2Calldata === 'string' ? { l2Calldata: rec.l2Calldata as Hex } : {}),
    ...(typeof rec.l1GasLimit === 'string' ? { l1GasLimit: rec.l1GasLimit } : {}),
    ...(signedRawTx ? { signedRawTx: signedRawTx as Hex } : {}),
  };
}

async function jsonRpcPost(
  rpcUrl: string,
  method: string,
  params: readonly unknown[],
  fetchImpl: typeof fetch = globalThis.fetch,
): Promise<unknown> {
  const resp = await fetchImpl(rpcUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  const body = (await resp.json()) as { result?: unknown; error?: { message?: string } };
  if (body.error) {
    throw new Error(body.error.message || `JSON-RPC ${method} failed.`);
  }
  return body.result;
}

/**
 * Broadcasts a previously offline-signed `SignedEscapePacketV1` on an online device.
 * If `signedRawTx` is already attached, submits `eth_sendRawTransaction` directly with ZERO private keys.
 */
export async function broadcastSignedEscapePacket(input: {
  packet: SignedEscapePacketV1 | string;
  rpcUrl?: string;
  gasKey?: Hex | string;
  fetchImpl?: typeof fetch;
  dryRun?: boolean;
}): Promise<{
  ok: true;
  broadcast: boolean;
  dryRun: boolean;
  chainId: number;
  to: Address;
  slipId: string;
  mode: EscapeExecutionMode;
  hasSignedRawTx: boolean;
  txHash?: Hex;
}> {
  const pkt = parseSignedEscapePacket(input.packet);
  if (input.dryRun) {
    return {
      ok: true,
      broadcast: false,
      dryRun: true,
      chainId: pkt.chainId,
      to: pkt.to,
      slipId: pkt.slipId,
      mode: pkt.mode,
      hasSignedRawTx: Boolean(pkt.signedRawTx),
    };
  }
  const rpcUrl =
    input.rpcUrl ??
    (pkt.chainId === ETHEREUM_L1_CHAIN_ID ? DEFAULT_L1_RPC_URLS[0] : DEFAULT_BASE_RPC_URLS[0]);
  const fetchFn = input.fetchImpl ?? globalThis.fetch;

  if (pkt.signedRawTx) {
    const txHash = (await jsonRpcPost(
      rpcUrl,
      'eth_sendRawTransaction',
      [pkt.signedRawTx],
      fetchFn,
    )) as Hex;
    return {
      ok: true,
      broadcast: true,
      dryRun: false,
      chainId: pkt.chainId,
      to: pkt.to,
      slipId: pkt.slipId,
      mode: pkt.mode,
      hasSignedRawTx: true,
      txHash,
    };
  }

  if (!input.gasKey) {
    throw new Error(
      'Packet contains calldata only (no signedRawTx); provide --gas-key on the online device to pay network fee.',
    );
  }
  const account = privateKeyToAccount(normalizeValidPrivateKey(input.gasKey));
  if (input.fetchImpl) {
    const [txCountHex, gasPriceHex] = (await Promise.all([
      jsonRpcPost(rpcUrl, 'eth_getTransactionCount', [account.address, 'pending'], fetchFn),
      jsonRpcPost(rpcUrl, 'eth_gasPrice', [], fetchFn),
    ])) as [Hex, Hex];
    const gp = BigInt(gasPriceHex);
    const maxPrio = pkt.chainId === ETHEREUM_L1_CHAIN_ID ? 1_500_000_000n : 10_000_000n;
    const rawTx = await account.signTransaction({
      type: 'eip1559',
      chainId: pkt.chainId,
      nonce: Number(BigInt(txCountHex)),
      maxPriorityFeePerGas: maxPrio,
      maxFeePerGas: gp * 2n + maxPrio,
      gas: pkt.l1GasLimit ? BigInt(pkt.l1GasLimit) : 350_000n,
      to: pkt.to,
      value: BigInt(pkt.value),
      data: pkt.calldata,
    });
    const txHash = (await jsonRpcPost(rpcUrl, 'eth_sendRawTransaction', [rawTx], fetchFn)) as Hex;
    return {
      ok: true,
      broadcast: true,
      dryRun: false,
      chainId: pkt.chainId,
      to: pkt.to,
      slipId: pkt.slipId,
      mode: pkt.mode,
      hasSignedRawTx: false,
      txHash,
    };
  }

  const walletClient = createWalletClient({
    account,
    chain: resolveEscapeChain(pkt.chainId, rpcUrl),
    transport: http(rpcUrl),
  });
  const txHash = await walletClient.sendTransaction({
    to: pkt.to,
    data: pkt.calldata,
    value: BigInt(pkt.value),
    ...(pkt.l1GasLimit ? { gas: BigInt(pkt.l1GasLimit) } : {}),
  });
  return {
    ok: true,
    broadcast: true,
    dryRun: false,
    chainId: pkt.chainId,
    to: pkt.to,
    slipId: pkt.slipId,
    mode: pkt.mode,
    hasSignedRawTx: false,
    txHash,
  };
}

export interface ExecuteEscapePlanInput {
  mode?: EscapeExecutionMode;
  link?: string;
  vault?: VaultTag;
  vaultAddress?: Address | string;
  chainId?: number;
  domainVersion?: '2' | '3';
  slipId?: bigint | number | string;
  recipient?: Address | string;
  code?: string;
  codeSalt?: string;
  shares?: readonly string[];
  claimKey?: Hex | string;
  /** Optional offline overrides (skip Base/L1 RPC lookup completely when supplied) */
  slipNonce?: bigint | number | string;
  slipAmount?: bigint | number | string;
  slipAsset?: string;
  deadline?: bigint | number | string;
  nowSeconds?: bigint | number;
  relayer?: Address | string;
  carrier?: Address | string;
  carrierFee?: bigint | number | string;
  /** Privacy switch: refuse direct self-sponsored broadcast where msg.sender === recipient (`ReferrerBound`). */
  suppressReferrer?: boolean;
  /** Offline EIP-1559 tx parameters for zero-network Tails USB `signedRawTx` generation. */
  txNonce?: bigint | number | string;
  maxFeePerGas?: bigint | number | string;
  maxPriorityFeePerGas?: bigint | number | string;
  gasLimit?: bigint | number | string;
  gasKey?: Hex | string;
  paymasterKey?: Hex | string;
  carrierKey?: Hex | string;
  l1GasKey?: Hex | string;
  l1GasLimit?: bigint | number | string;
  rpcUrl?: string;
  l1RpcUrl?: string;
  bundlerUrls?: readonly string[];
  bundlerFetch?: typeof fetch;
  publicClient?: BaseCompatiblePublicClient;
  l1PublicClient?: BaseCompatiblePublicClient;
  broadcast?: boolean;
}

export interface ExecuteEscapePlanResult {
  ok: true;
  mode: EscapeExecutionMode;
  broadcast: boolean;
  vault: VaultTag;
  vaultAddress: Address;
  slipId: string;
  chainId: number;
  to: Address;
  calldata: Hex;
  value: string;
  deadline: string;
  recipient?: Address;
  carrier?: Address;
  carrierFee?: string;
  paymentAmount?: string;
  claimAddress?: Address;
  l2Calldata?: Hex;
  l1GasLimit?: string;
  signedRawTx?: Hex;
  packet: SignedEscapePacketV1;
  txHash?: Hex;
  userOpHash?: Hex;
  bundlerUrl?: string;
}

function resolveMode(input: ExecuteEscapePlanInput): EscapeExecutionMode {
  if (input.mode) return input.mode;
  if (input.carrier) return 'carrier-split';
  return 'direct';
}

function buildPacketFromPlan(baseFields: Omit<SignedEscapePacketV1, 'format' | 'version'>): SignedEscapePacketV1 {
  return {
    format: 'cryptoslip-signed-escape-v1',
    version: 1,
    ...baseFields,
  };
}

async function signOfflineRawTxIfParamsPresent(params: {
  gasKey?: Hex | string;
  chainId: number;
  txNonce?: bigint | number | string;
  maxFeePerGas?: bigint | number | string;
  maxPriorityFeePerGas?: bigint | number | string;
  gasLimit?: bigint | number | string;
  to: Address;
  value: bigint;
  data: Hex;
}): Promise<Hex | undefined> {
  if (
    !params.gasKey ||
    params.txNonce === undefined ||
    params.maxFeePerGas === undefined ||
    params.maxPriorityFeePerGas === undefined
  ) {
    return undefined;
  }
  const account = privateKeyToAccount(normalizeValidPrivateKey(params.gasKey));
  return account.signTransaction({
    type: 'eip1559',
    chainId: params.chainId,
    nonce: Number(BigInt(params.txNonce)),
    maxFeePerGas: BigInt(params.maxFeePerGas),
    maxPriorityFeePerGas: BigInt(params.maxPriorityFeePerGas),
    gas: params.gasLimit !== undefined ? BigInt(params.gasLimit) : DEFAULT_L1_FORCED_GAS_LIMIT,
    to: params.to,
    value: params.value,
    data: params.data,
  });
}

export async function executeEscapePlan(
  input: ExecuteEscapePlanInput,
): Promise<ExecuteEscapePlanResult> {
  const mode = resolveMode(input);
  const parsedLink = input.link ? parseSlipUrl(input.link) : null;
  const vault = input.vault ?? parsedLink?.vault ?? ISSUE_VAULT;
  const effectiveVaultAddress = input.vaultAddress
    ? assertStrictEip55Address(input.vaultAddress)
    : VAULTS[vault].address;
  const effectiveChainId = input.chainId ?? BASE_CHAIN_ID;
  const rawSlipId = input.slipId ?? parsedLink?.id;
  if (rawSlipId === undefined || rawSlipId === '') {
    throw new Error('Provide either a slip link or an explicit --slip-id.');
  }
  const slipId = BigInt(rawSlipId);
  const nowSec =
    input.nowSeconds !== undefined
      ? BigInt(input.nowSeconds)
      : BigInt(Math.floor(Date.now() / 1000));
  const defaultWindow =
    mode === 'l1-force'
      ? BigInt(DEFAULT_L1_FORCED_DEADLINE_SECONDS)
      : DEFAULT_PERMIT_TTL_SECONDS;
  const deadline =
    input.deadline !== undefined ? BigInt(input.deadline) : nowSec + defaultWindow;

  if (mode === 'refund') {
    const call = buildDirectRefundCall({
      slipId,
      vault,
      vaultAddress: effectiveVaultAddress,
      chainId: effectiveChainId,
    });
    const signedRawTx = !input.broadcast
      ? await signOfflineRawTxIfParamsPresent({
          gasKey: input.gasKey,
          chainId: call.chainId,
          txNonce: input.txNonce,
          maxFeePerGas: input.maxFeePerGas,
          maxPriorityFeePerGas: input.maxPriorityFeePerGas,
          gasLimit: input.gasLimit,
          to: call.to,
          value: call.value,
          data: call.calldata,
        })
      : undefined;
    const packet = buildPacketFromPlan({
      mode,
      chainId: call.chainId,
      vault,
      vaultAddress: effectiveVaultAddress,
      slipId: slipId.toString(),
      to: call.to,
      value: call.value.toString(),
      calldata: call.calldata,
      deadline: deadline.toString(),
      ...(signedRawTx ? { signedRawTx } : {}),
    });
    if (!input.broadcast) {
      return {
        ok: true,
        mode,
        broadcast: false,
        vault,
        vaultAddress: effectiveVaultAddress,
        slipId: slipId.toString(),
        chainId: call.chainId,
        to: call.to,
        calldata: call.calldata,
        value: call.value.toString(),
        deadline: deadline.toString(),
        ...(signedRawTx ? { signedRawTx } : {}),
        packet,
      };
    }
    const senderKey = input.gasKey;
    if (!senderKey) {
      throw new Error('Broadcasting a refund transaction requires --gas-key (or CRYPTOSLIP_GAS_KEY).');
    }
    const account = privateKeyToAccount(normalizeValidPrivateKey(senderKey));
    const walletClient = createWalletClient({
      account,
      chain: resolveEscapeChain(call.chainId, input.rpcUrl),
      transport: http(input.rpcUrl ?? DEFAULT_BASE_RPC_URLS[0]),
    });
    const txHash = await walletClient.sendTransaction({
      to: call.to,
      data: call.calldata,
      value: call.value,
    });
    return {
      ok: true,
      mode,
      broadcast: true,
      vault,
      vaultAddress: effectiveVaultAddress,
      slipId: slipId.toString(),
      chainId: call.chainId,
      to: call.to,
      calldata: call.calldata,
      value: call.value.toString(),
      deadline: deadline.toString(),
      packet,
      txHash,
    };
  }

  if (!input.recipient) {
    throw new Error('Provide a valid 0x recipient address via --to.');
  }
  const recipient = assertStrictEip55Address(input.recipient);

  const resolvedKey = await resolveEscapeClaimKey({
    link: input.link,
    code: input.code,
    codeSalt: input.codeSalt,
    shares: input.shares,
    claimKey: input.claimKey,
  });

  const needsOnChainRead =
    input.slipNonce === undefined ||
    (mode === 'carrier-split' && (input.slipAmount === undefined || !input.slipAsset));

  const onChainSlip = needsOnChainRead
    ? await readOnChainSlipForEscape({
        slipId,
        vault,
        vaultAddress: effectiveVaultAddress,
        chainId: effectiveChainId,
        publicClient: input.publicClient,
        rpcUrl: input.rpcUrl,
      })
    : null;

  const nonce =
    input.slipNonce !== undefined ? BigInt(input.slipNonce) : onChainSlip!.nonce;

  let claimKey = resolvedKey.privateKey;
  let claimAddress = resolvedKey.address;
  if (
    onChainSlip &&
    onChainSlip.claimSigner.toLowerCase() !== claimAddress.toLowerCase() &&
    (resolvedKey.source === 'shares' || resolvedKey.source === 'claim-key')
  ) {
    const keptMatch = tryDeriveKeptClaimKey(
      claimKey,
      vault,
      slipId,
      nonce,
      onChainSlip.claimSigner,
    );
    if (keptMatch) {
      claimKey = keptMatch.privateKey;
      claimAddress = keptMatch.address;
    }
  }

  if (mode === 'carrier-split') {
    if (!input.carrier) {
      throw new Error('Carrier split exit requires a valid --carrier address.');
    }
    const carrier = assertStrictEip55Address(input.carrier);
    const slipAsset =
      input.slipAsset ??
      onChainSlip?.asset ??
      parsedLink?.sdkAsset ??
      'USDC';
    let slipAmount: bigint;
    if (input.slipAmount !== undefined) {
      slipAmount = BigInt(input.slipAmount);
    } else if (onChainSlip) {
      slipAmount = onChainSlip.amount;
    } else {
      throw new Error('Carrier split requires on-chain amount or explicit --amount.');
    }
    const carrierFee =
      input.carrierFee !== undefined
        ? BigInt(input.carrierFee)
        : minSlipAmount(resolveAssetMetadata(slipAsset).symbol, vault);

    const call = await buildCarrierSplitEscapeCall({
      slipId,
      assetOrAddress: slipAsset,
      slipAmount,
      recipient,
      carrier,
      carrierFee,
      claimKey,
      nonce,
      deadline,
      vault,
      vaultAddress: effectiveVaultAddress,
      domainVersion: input.domainVersion,
      chainId: effectiveChainId,
      relayer: input.relayer,
    });

    const signedRawTx = !input.broadcast
      ? await signOfflineRawTxIfParamsPresent({
          gasKey: input.carrierKey ?? input.gasKey,
          chainId: call.chainId,
          txNonce: input.txNonce,
          maxFeePerGas: input.maxFeePerGas,
          maxPriorityFeePerGas: input.maxPriorityFeePerGas,
          gasLimit: input.gasLimit,
          to: call.to,
          value: call.value,
          data: call.calldata,
        })
      : undefined;
    const packet = buildPacketFromPlan({
      mode,
      chainId: call.chainId,
      vault,
      vaultAddress: effectiveVaultAddress,
      slipId: slipId.toString(),
      to: call.to,
      value: call.value.toString(),
      calldata: call.calldata,
      deadline: call.deadline.toString(),
      recipient,
      carrier,
      carrierFee: call.carrierFee.toString(),
      paymentAmount: call.paymentAmount.toString(),
      claimAddress,
      ...(signedRawTx ? { signedRawTx } : {}),
    });

    if (!input.broadcast) {
      return {
        ok: true,
        mode,
        broadcast: false,
        vault,
        vaultAddress: effectiveVaultAddress,
        slipId: slipId.toString(),
        chainId: call.chainId,
        to: call.to,
        calldata: call.calldata,
        value: call.value.toString(),
        deadline: call.deadline.toString(),
        recipient,
        carrier,
        carrierFee: call.carrierFee.toString(),
        paymentAmount: call.paymentAmount.toString(),
        claimAddress,
        ...(signedRawTx ? { signedRawTx } : {}),
        packet,
      };
    }

    const effectiveKey = input.carrierKey ?? input.gasKey;
    if (!effectiveKey) {
      throw new Error('Broadcasting a carrier-split tx requires --carrier-key or --gas-key.');
    }
    const account = privateKeyToAccount(normalizeValidPrivateKey(effectiveKey));
    const walletClient = createWalletClient({
      account,
      chain: resolveEscapeChain(call.chainId, input.rpcUrl),
      transport: http(input.rpcUrl ?? DEFAULT_BASE_RPC_URLS[0]),
    });
    const txHash = await walletClient.sendTransaction({
      to: call.to,
      data: call.calldata,
      value: call.value,
    });
    return {
      ok: true,
      mode,
      broadcast: true,
      vault,
      vaultAddress: effectiveVaultAddress,
      slipId: slipId.toString(),
      chainId: call.chainId,
      to: call.to,
      calldata: call.calldata,
      value: call.value.toString(),
      deadline: call.deadline.toString(),
      recipient,
      carrier,
      carrierFee: call.carrierFee.toString(),
      paymentAmount: call.paymentAmount.toString(),
      claimAddress,
      packet,
      txHash,
    };
  }

  if (input.suppressReferrer && (mode === 'direct' || mode === 'paymaster')) {
    const gasCandidateKey = mode === 'paymaster' ? input.paymasterKey ?? input.gasKey : input.gasKey;
    if (gasCandidateKey) {
      const senderAddr = privateKeyToAddress(normalizeValidPrivateKey(gasCandidateKey));
      if (senderAddr.toLowerCase() === recipient.toLowerCase()) {
        throw new Error(
          'suppressReferrer: gas payer matches recipient, which triggers on-chain ReferrerBound(recipient, creator). Use a different gas key, carrier-split, or l1-force.',
        );
      }
    }
  }

  const directCall = await buildDirectEscapeCall({
    slipId,
    recipient,
    claimKey,
    nonce,
    deadline,
    vault,
    vaultAddress: effectiveVaultAddress,
    domainVersion: input.domainVersion,
    chainId: effectiveChainId,
    relayer: input.relayer,
  });

  if (mode === 'l1-force') {
    const l1 = buildL1ForcedEscapeDeposit({
      l2Calldata: directCall.calldata,
      vault,
      l2Target: effectiveVaultAddress,
      gasLimit: input.l1GasLimit !== undefined ? BigInt(input.l1GasLimit) : undefined,
      deadline,
      nowSeconds: nowSec,
    });
    const signedRawTx = !input.broadcast
      ? await signOfflineRawTxIfParamsPresent({
          gasKey: input.l1GasKey ?? input.gasKey,
          chainId: l1.chainId,
          txNonce: input.txNonce,
          maxFeePerGas: input.maxFeePerGas,
          maxPriorityFeePerGas: input.maxPriorityFeePerGas,
          gasLimit: input.gasLimit ?? l1.gasLimit,
          to: l1.portalAddress,
          value: l1.value,
          data: l1.calldata,
        })
      : undefined;
    const packet = buildPacketFromPlan({
      mode,
      chainId: l1.chainId,
      vault,
      vaultAddress: effectiveVaultAddress,
      slipId: slipId.toString(),
      to: l1.portalAddress,
      value: l1.value.toString(),
      calldata: l1.calldata,
      deadline: l1.deadline.toString(),
      recipient,
      claimAddress,
      l2Calldata: directCall.calldata,
      l1GasLimit: l1.gasLimit.toString(),
      ...(signedRawTx ? { signedRawTx } : {}),
    });
    if (!input.broadcast) {
      return {
        ok: true,
        mode,
        broadcast: false,
        vault,
        vaultAddress: effectiveVaultAddress,
        slipId: slipId.toString(),
        chainId: l1.chainId,
        to: l1.portalAddress,
        calldata: l1.calldata,
        value: l1.value.toString(),
        deadline: l1.deadline.toString(),
        recipient,
        claimAddress,
        l2Calldata: directCall.calldata,
        l1GasLimit: l1.gasLimit.toString(),
        ...(signedRawTx ? { signedRawTx } : {}),
        packet,
      };
    }
    const l1Key = input.l1GasKey ?? input.gasKey;
    if (!l1Key) {
      throw new Error('Broadcasting an L1 forced inclusion tx requires --l1-gas-key (or CRYPTOSLIP_L1_GAS_KEY).');
    }
    const l1Account = privateKeyToAccount(normalizeValidPrivateKey(l1Key));
    const l1Wallet = createWalletClient({
      account: l1Account,
      chain: mainnet,
      transport: http(input.l1RpcUrl ?? DEFAULT_L1_RPC_URLS[0]),
    });
    const txHash = await l1Wallet.sendTransaction({
      to: l1.portalAddress,
      data: l1.calldata,
      value: l1.value,
      gas: l1.gasLimit,
    });
    return {
      ok: true,
      mode,
      broadcast: true,
      vault,
      vaultAddress: effectiveVaultAddress,
      slipId: slipId.toString(),
      chainId: l1.chainId,
      to: l1.portalAddress,
      calldata: l1.calldata,
      value: l1.value.toString(),
      deadline: l1.deadline.toString(),
      recipient,
      claimAddress,
      l2Calldata: directCall.calldata,
      l1GasLimit: l1.gasLimit.toString(),
      packet,
      txHash,
    };
  }

  if (mode === 'paymaster') {
    const packet = buildPacketFromPlan({
      mode,
      chainId: directCall.chainId,
      vault,
      vaultAddress: effectiveVaultAddress,
      slipId: slipId.toString(),
      to: directCall.to,
      value: directCall.value.toString(),
      calldata: directCall.calldata,
      deadline: directCall.deadline.toString(),
      recipient,
      claimAddress,
    });
    if (!input.broadcast) {
      return {
        ok: true,
        mode,
        broadcast: false,
        vault,
        vaultAddress: effectiveVaultAddress,
        slipId: slipId.toString(),
        chainId: directCall.chainId,
        to: directCall.to,
        calldata: directCall.calldata,
        value: directCall.value.toString(),
        deadline: directCall.deadline.toString(),
        recipient,
        claimAddress,
        packet,
      };
    }
    const pmKey = input.paymasterKey ?? input.gasKey;
    if (!pmKey) {
      throw new Error('Broadcasting via Circle USDC paymaster requires --paymaster-key (or --gas-key).');
    }
    const client =
      input.publicClient ??
      createPublicClient({
        chain: resolveEscapeChain(directCall.chainId, input.rpcUrl),
        transport: http(input.rpcUrl ?? DEFAULT_BASE_RPC_URLS[0]),
      });
    const pmRes = await executeViaCircleUsdcPaymaster({
      signerKey: normalizeValidPrivateKey(pmKey),
      calls: [{ to: directCall.to, data: directCall.calldata, value: directCall.value }],
      publicClient: client,
      bundlerUrls: input.bundlerUrls,
      bundlerFetch: input.bundlerFetch,
      disableBuilderAttribution: true,
    });
    return {
      ok: true,
      mode,
      broadcast: true,
      vault,
      vaultAddress: effectiveVaultAddress,
      slipId: slipId.toString(),
      chainId: directCall.chainId,
      to: directCall.to,
      calldata: directCall.calldata,
      value: directCall.value.toString(),
      deadline: directCall.deadline.toString(),
      recipient,
      claimAddress,
      packet,
      txHash: pmRes.txHash,
      userOpHash: pmRes.userOpHash,
      bundlerUrl: pmRes.bundlerUrl,
    };
  }

  // Default: direct cashWithPermit
  const signedRawTx = !input.broadcast
    ? await signOfflineRawTxIfParamsPresent({
        gasKey: input.gasKey,
        chainId: directCall.chainId,
        txNonce: input.txNonce,
        maxFeePerGas: input.maxFeePerGas,
        maxPriorityFeePerGas: input.maxPriorityFeePerGas,
        gasLimit: input.gasLimit,
        to: directCall.to,
        value: directCall.value,
        data: directCall.calldata,
      })
    : undefined;
  const packet = buildPacketFromPlan({
    mode: 'direct',
    chainId: directCall.chainId,
    vault,
    vaultAddress: effectiveVaultAddress,
    slipId: slipId.toString(),
    to: directCall.to,
    value: directCall.value.toString(),
    calldata: directCall.calldata,
    deadline: directCall.deadline.toString(),
    recipient,
    claimAddress,
    ...(signedRawTx ? { signedRawTx } : {}),
  });

  if (!input.broadcast) {
    return {
      ok: true,
      mode: 'direct',
      broadcast: false,
      vault,
      vaultAddress: effectiveVaultAddress,
      slipId: slipId.toString(),
      chainId: directCall.chainId,
      to: directCall.to,
      calldata: directCall.calldata,
      value: directCall.value.toString(),
      deadline: directCall.deadline.toString(),
      recipient,
      claimAddress,
      ...(signedRawTx ? { signedRawTx } : {}),
      packet,
    };
  }

  const gasKey = input.gasKey;
  if (!gasKey) {
    throw new Error('Broadcasting directly to Base requires --gas-key (or CRYPTOSLIP_GAS_KEY).');
  }
  const account = privateKeyToAccount(normalizeValidPrivateKey(gasKey));
  const walletClient = createWalletClient({
    account,
    chain: resolveEscapeChain(directCall.chainId, input.rpcUrl),
    transport: http(input.rpcUrl ?? DEFAULT_BASE_RPC_URLS[0]),
  });
  const txHash = await walletClient.sendTransaction({
    to: directCall.to,
    data: directCall.calldata,
    value: directCall.value,
  });
  return {
    ok: true,
    mode: 'direct',
    broadcast: true,
    vault,
    vaultAddress: effectiveVaultAddress,
    slipId: slipId.toString(),
    chainId: directCall.chainId,
    to: directCall.to,
    calldata: directCall.calldata,
    value: directCall.value.toString(),
    deadline: directCall.deadline.toString(),
    recipient,
    claimAddress,
    packet,
    txHash,
  };
}
