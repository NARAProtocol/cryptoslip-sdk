import { createHash, randomBytes } from 'node:crypto';
import {
  encodeAbiParameters,
  encodeFunctionData,
  getAddress,
  hexToBytes,
  keccak256,
  parseAbiParameters,
  stringToBytes,
  type Address,
  type Hex,
} from 'viem';
import { BASE_CHAIN_ID, ZERO_ADDRESS } from './constants.js';
import { parseRecoveryShare } from './escape.js';

export const WOTS_W = 16 as const;
export const WOTS_MSG_LEN = 64 as const;
export const WOTS_CSUM_LEN = 3 as const;
export const WOTS_TOTAL_CHAINS = 67 as const;
export const ZERO_BYTES32 =
  '0x0000000000000000000000000000000000000000000000000000000000000000' as const satisfies Hex;

export const PQ_SPEND_TYPEHASH = keccak256(
  stringToBytes(
    'CryptoSlipPQSpendV1(uint256 chainId,address vault,uint256 slotId,address recipient,uint256 payoutAmount,bytes32 changePqRoot,address relayer,uint256 relayerFee,uint256 deadline)',
  ),
);

export const CRYPTO_SLIP_PQ_VAULT_V1_ABI = [
  {
    type: 'function',
    name: 'depositETH',
    stateMutability: 'payable',
    inputs: [{ name: 'pqRoot', type: 'bytes32' }],
    outputs: [{ name: 'slotId', type: 'uint256' }],
  },
  {
    type: 'function',
    name: 'depositERC20',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'token', type: 'address' },
      { name: 'amount', type: 'uint256' },
      { name: 'pqRoot', type: 'bytes32' },
    ],
    outputs: [{ name: 'slotId', type: 'uint256' }],
  },
  {
    type: 'function',
    name: 'computeSpendDigest',
    stateMutability: 'view',
    inputs: [
      {
        name: 'p',
        type: 'tuple',
        components: [
          { name: 'slotId', type: 'uint256' },
          { name: 'recipient', type: 'address' },
          { name: 'payoutAmount', type: 'uint256' },
          { name: 'changePqRoot', type: 'bytes32' },
          { name: 'relayer', type: 'address' },
          { name: 'relayerFee', type: 'uint256' },
          { name: 'deadline', type: 'uint256' },
        ],
      },
    ],
    outputs: [{ name: '', type: 'bytes32' }],
  },
  {
    type: 'function',
    name: 'verifyWotsRoot',
    stateMutability: 'pure',
    inputs: [
      { name: 'pubSeed', type: 'bytes32' },
      { name: 'msgDigest', type: 'bytes32' },
      { name: 'sig', type: 'bytes32[67]' },
    ],
    outputs: [{ name: '', type: 'bytes32' }],
  },
  {
    type: 'function',
    name: 'spendWithWots',
    stateMutability: 'nonpayable',
    inputs: [
      {
        name: 'p',
        type: 'tuple',
        components: [
          { name: 'slotId', type: 'uint256' },
          { name: 'recipient', type: 'address' },
          { name: 'payoutAmount', type: 'uint256' },
          { name: 'changePqRoot', type: 'bytes32' },
          { name: 'relayer', type: 'address' },
          { name: 'relayerFee', type: 'uint256' },
          { name: 'deadline', type: 'uint256' },
        ],
      },
      { name: 'pubSeed', type: 'bytes32' },
      { name: 'sig', type: 'bytes32[67]' },
    ],
    outputs: [{ name: 'changeSlotId', type: 'uint256' }],
  },
  {
    type: 'function',
    name: 'withdrawCredit',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'asset', type: 'address' },
      { name: 'to', type: 'address' },
    ],
    outputs: [{ name: 'amount', type: 'uint256' }],
  },
  {
    type: 'function',
    name: 'slots',
    stateMutability: 'view',
    inputs: [{ name: 'slotId', type: 'uint256' }],
    outputs: [
      { name: 'asset', type: 'address' },
      { name: 'amount', type: 'uint256' },
      { name: 'pqRoot', type: 'bytes32' },
      { name: 'spent', type: 'bool' },
    ],
  },
  {
    type: 'function',
    name: 'claimable',
    stateMutability: 'view',
    inputs: [
      { name: 'asset', type: 'address' },
      { name: 'account', type: 'address' },
    ],
    outputs: [{ name: '', type: 'uint256' }],
  },
  {
    type: 'function',
    name: 'usedPqRoots',
    stateMutability: 'view',
    inputs: [{ name: 'pqRoot', type: 'bytes32' }],
    outputs: [{ name: '', type: 'bool' }],
  },
] as const;

export class WotsKeyReuseError extends Error {
  readonly code = 'WOTS_ONE_TIME_KEY_REUSE' as const;
  readonly pqRoot: Hex;

  constructor(pqRoot: Hex, message?: string) {
    super(
      message ??
        `Refusing WOTS+ reuse on ${pqRoot}: signing two different digests with one one-time root compromises private keys.`,
    );
    this.name = 'WotsKeyReuseError';
    this.pqRoot = pqRoot;
  }
}

export interface WotsKeypair {
  readonly scheme: 'WOTS+-keccak256-w16-L67';
  readonly masterSeed: Hex;
  readonly pubSeed: Hex;
  readonly pqRoot: Hex;
}

export interface PqSpendParams {
  readonly vaultAddress: Address | string;
  readonly slotId: bigint | number | string;
  readonly recipient: Address | string;
  readonly payoutAmount: bigint | number | string;
  readonly changePqRoot?: Hex | string;
  readonly relayer?: Address | string;
  readonly relayerFee?: bigint | number | string;
  readonly deadline?: bigint | number | string;
  readonly chainId?: number;
}

export interface SignedPqSpend {
  readonly spendDigest: Hex;
  readonly pqRoot: Hex;
  readonly pubSeed: Hex;
  readonly signature: readonly Hex[];
  readonly calldata: Hex;
  readonly to: Address;
  readonly chainId: number;
  readonly params: {
    readonly slotId: bigint;
    readonly recipient: Address;
    readonly payoutAmount: bigint;
    readonly changePqRoot: Hex;
    readonly relayer: Address;
    readonly relayerFee: bigint;
    readonly deadline: bigint;
  };
}

const signedDigestCacheByRoot = new Map<string, { digest: Hex; signature: readonly Hex[] }>();

function normalizeBytes32Hex(raw: string, label: string): Hex {
  const clean = (raw || '').trim().replace(/^0x/i, '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) {
    throw new Error(`Expected 32-byte hex string for ${label}.`);
  }
  return `0x${clean}` as Hex;
}

function bytes32ToUint8(hex: Hex): Uint8Array {
  return hexToBytes(hex);
}

function uint8ToBytes32(bytes: Uint8Array): Hex {
  let out = '0x';
  for (let i = 0; i < 32; i++) {
    out += (bytes[i] ?? 0).toString(16).padStart(2, '0');
  }
  return out as Hex;
}

function mixSeedWithEntropy(baseBytes: Uint8Array, extraEntropy?: string): Uint8Array {
  if (!extraEntropy || extraEntropy.trim().length === 0) return baseBytes;
  const hashed = createHash('sha256')
    .update(baseBytes)
    .update(Buffer.from(extraEntropy, 'utf8'))
    .digest();
  return new Uint8Array(hashed);
}

function deriveSecretLeaf(masterSeed: Uint8Array, pubSeed: Uint8Array, chainIdx: number): Uint8Array {
  // keccak256(0x00 || masterSeed(32) || pubSeed(32) || uint8(chainIdx)) -> 66 bytes
  const buf = new Uint8Array(66);
  buf[0] = 0x00;
  buf.set(masterSeed, 1);
  buf.set(pubSeed, 33);
  buf[65] = chainIdx & 0xff;
  return hexToBytes(keccak256(buf));
}

function wotsStepHash(
  pubSeed: Uint8Array,
  chainIdx: number,
  stepIdx: number,
  val: Uint8Array,
): Uint8Array {
  // keccak256(0x01 || pubSeed(32) || uint8(chainIdx) || uint8(stepIdx) || val(32)) -> 67 bytes
  const buf = new Uint8Array(67);
  buf[0] = 0x01;
  buf.set(pubSeed, 1);
  buf[33] = chainIdx & 0xff;
  buf[34] = stepIdx & 0xff;
  buf.set(val, 35);
  return hexToBytes(keccak256(buf));
}

export function extractWotsDigitsWithChecksum(msgDigest: Hex): number[] {
  const digestBytes = bytes32ToUint8(normalizeBytes32Hex(msgDigest, 'msgDigest'));
  const digits: number[] = Array.from({ length: WOTS_TOTAL_CHAINS }, () => 0);
  let csum = 0;
  for (let i = 0; i < 32; i++) {
    const b = digestBytes[i] ?? 0;
    const hi = (b >> 4) & 0x0f;
    const lo = b & 0x0f;
    digits[i * 2] = hi;
    digits[i * 2 + 1] = lo;
    csum += (15 - hi) + (15 - lo);
  }
  digits[64] = (csum >> 8) & 0x0f;
  digits[65] = (csum >> 4) & 0x0f;
  digits[66] = csum & 0x0f;
  return digits;
}

export function deriveWotsPublicRoot(masterSeedHex: Hex | string, pubSeedHex: Hex | string): Hex {
  const masterSeed = bytes32ToUint8(normalizeBytes32Hex(masterSeedHex, 'masterSeed'));
  const pubSeed = bytes32ToUint8(normalizeBytes32Hex(pubSeedHex, 'pubSeed'));
  const rootBuf = new Uint8Array(2177);
  rootBuf[0] = 0x02;
  rootBuf.set(pubSeed, 1);

  for (let i = 0; i < WOTS_TOTAL_CHAINS; i++) {
    let v = deriveSecretLeaf(masterSeed, pubSeed, i);
    for (let step = 0; step < 15; step++) {
      v = wotsStepHash(pubSeed, i, step, v);
    }
    rootBuf.set(v, 33 + i * 32);
  }
  return keccak256(rootBuf);
}

export function generateWotsKeypair(opts?: {
  masterSeed?: Hex | string;
  pubSeed?: Hex | string;
  extraEntropy?: string;
}): WotsKeypair {
  const masterBytes = opts?.masterSeed
    ? bytes32ToUint8(normalizeBytes32Hex(opts.masterSeed, 'masterSeed'))
    : mixSeedWithEntropy(new Uint8Array(randomBytes(32)), opts?.extraEntropy);
  const pubBytes = opts?.pubSeed
    ? bytes32ToUint8(normalizeBytes32Hex(opts.pubSeed, 'pubSeed'))
    : new Uint8Array(randomBytes(32));

  const masterSeed = uint8ToBytes32(masterBytes);
  const pubSeed = uint8ToBytes32(pubBytes);
  const pqRoot = deriveWotsPublicRoot(masterSeed, pubSeed);

  return {
    scheme: 'WOTS+-keccak256-w16-L67',
    masterSeed,
    pubSeed,
    pqRoot,
  };
}

export function computePqSpendDigest(params: PqSpendParams): Hex {
  const chainId = BigInt(params.chainId ?? BASE_CHAIN_ID);
  const vault = getAddress(params.vaultAddress);
  const slotId = BigInt(params.slotId);
  const recipient = getAddress(params.recipient);
  const payoutAmount = BigInt(params.payoutAmount);
  const changePqRoot = params.changePqRoot
    ? normalizeBytes32Hex(params.changePqRoot, 'changePqRoot')
    : ZERO_BYTES32;
  const relayer = params.relayer ? getAddress(params.relayer) : ZERO_ADDRESS;
  const relayerFee = BigInt(params.relayerFee ?? 0n);
  const deadline = BigInt(params.deadline ?? 0n);

  return keccak256(
    encodeAbiParameters(
      parseAbiParameters(
        'bytes32, uint256, address, uint256, address, uint256, bytes32, address, uint256, uint256',
      ),
      [
        PQ_SPEND_TYPEHASH,
        chainId,
        vault,
        slotId,
        recipient,
        payoutAmount,
        changePqRoot,
        relayer,
        relayerFee,
        deadline,
      ],
    ),
  );
}

export function signWotsDigest(
  keypair: Pick<WotsKeypair, 'masterSeed' | 'pubSeed'> & { pqRoot?: Hex },
  msgDigest: Hex | string,
  opts?: { allowUnsafeReuse?: boolean },
): readonly Hex[] {
  const masterSeedHex = normalizeBytes32Hex(keypair.masterSeed, 'masterSeed');
  const pubSeedHex = normalizeBytes32Hex(keypair.pubSeed, 'pubSeed');
  const pqRoot = keypair.pqRoot
    ? normalizeBytes32Hex(keypair.pqRoot, 'pqRoot')
    : deriveWotsPublicRoot(masterSeedHex, pubSeedHex);
  const digest = normalizeBytes32Hex(msgDigest, 'msgDigest');
  const cacheKey = pqRoot.toLowerCase();

  const prior = signedDigestCacheByRoot.get(cacheKey);
  if (prior && !opts?.allowUnsafeReuse) {
    if (prior.digest.toLowerCase() === digest.toLowerCase()) {
      return prior.signature;
    }
    throw new WotsKeyReuseError(pqRoot);
  }

  const masterBytes = bytes32ToUint8(masterSeedHex);
  const pubBytes = bytes32ToUint8(pubSeedHex);
  const digits = extractWotsDigitsWithChecksum(digest);
  const signature: Hex[] = Array.from({ length: WOTS_TOTAL_CHAINS }, (): Hex => ZERO_BYTES32);

  for (let i = 0; i < WOTS_TOTAL_CHAINS; i++) {
    let v = deriveSecretLeaf(masterBytes, pubBytes, i);
    const d = digits[i] ?? 0;
    for (let step = 0; step < d; step++) {
      v = wotsStepHash(pubBytes, i, step, v);
    }
    signature[i] = uint8ToBytes32(v);
  }

  if (!verifyWotsSignature(pubSeedHex, digest, signature, pqRoot)) {
    throw new Error('Internal WOTS+ self-verification failed.');
  }
  if (!opts?.allowUnsafeReuse) {
    signedDigestCacheByRoot.set(cacheKey, { digest, signature });
  }
  return signature;
}

export function verifyWotsSignature(
  pubSeedHex: Hex | string,
  msgDigestHex: Hex | string,
  sig: readonly (Hex | string)[],
  expectedPqRootHex: Hex | string,
): boolean {
  if (sig.length !== WOTS_TOTAL_CHAINS) return false;
  const pubBytes = bytes32ToUint8(normalizeBytes32Hex(pubSeedHex, 'pubSeed'));
  const digest = normalizeBytes32Hex(msgDigestHex, 'msgDigest');
  const expectedRoot = normalizeBytes32Hex(expectedPqRootHex, 'expectedPqRoot');
  const digits = extractWotsDigitsWithChecksum(digest);

  const rootBuf = new Uint8Array(2177);
  rootBuf[0] = 0x02;
  rootBuf.set(pubBytes, 1);

  for (let i = 0; i < WOTS_TOTAL_CHAINS; i++) {
    let v = bytes32ToUint8(normalizeBytes32Hex(sig[i] ?? '', `sig[${i}]`));
    const d = digits[i] ?? 0;
    for (let step = d; step < 15; step++) {
      v = wotsStepHash(pubBytes, i, step, v);
    }
    rootBuf.set(v, 33 + i * 32);
  }

  return keccak256(rootBuf).toLowerCase() === expectedRoot.toLowerCase();
}

export function encodePqSpendCalldata(
  params: PqSpendParams,
  pubSeedHex: Hex | string,
  sig: readonly (Hex | string)[],
): Hex {
  if (sig.length !== WOTS_TOTAL_CHAINS) {
    throw new Error(`WOTS+ signature must contain exactly ${WOTS_TOTAL_CHAINS} hashes.`);
  }
  const pubSeed = normalizeBytes32Hex(pubSeedHex, 'pubSeed');
  const normalizedSig = sig.map((s, idx) =>
    normalizeBytes32Hex(s, `sig[${idx}]`),
  ) as unknown as readonly [Hex, ...Hex[]];
  const recipient = getAddress(params.recipient);
  const relayer = params.relayer ? getAddress(params.relayer) : ZERO_ADDRESS;
  const changePqRoot = params.changePqRoot
    ? normalizeBytes32Hex(params.changePqRoot, 'changePqRoot')
    : ZERO_BYTES32;

  return encodeFunctionData({
    abi: CRYPTO_SLIP_PQ_VAULT_V1_ABI,
    functionName: 'spendWithWots',
    args: [
      {
        slotId: BigInt(params.slotId),
        recipient,
        payoutAmount: BigInt(params.payoutAmount),
        changePqRoot,
        relayer,
        relayerFee: BigInt(params.relayerFee ?? 0n),
        deadline: BigInt(params.deadline ?? 0n),
      },
      pubSeed,
      normalizedSig as never,
    ],
  });
}

export function signWotsSpend(
  keypair: Pick<WotsKeypair, 'masterSeed' | 'pubSeed'> & { pqRoot?: Hex },
  params: PqSpendParams,
): SignedPqSpend {
  const pubSeed = normalizeBytes32Hex(keypair.pubSeed, 'pubSeed');
  const pqRoot = keypair.pqRoot
    ? normalizeBytes32Hex(keypair.pqRoot, 'pqRoot')
    : deriveWotsPublicRoot(keypair.masterSeed, pubSeed);

  const normalizedParams = {
    slotId: BigInt(params.slotId),
    recipient: getAddress(params.recipient),
    payoutAmount: BigInt(params.payoutAmount),
    changePqRoot: params.changePqRoot
      ? normalizeBytes32Hex(params.changePqRoot, 'changePqRoot')
      : ZERO_BYTES32,
    relayer: params.relayer ? getAddress(params.relayer) : ZERO_ADDRESS,
    relayerFee: BigInt(params.relayerFee ?? 0n),
    deadline: BigInt(params.deadline ?? 0n),
  };

  const chainId = params.chainId ?? BASE_CHAIN_ID;
  const to = getAddress(params.vaultAddress);
  const spendDigest = computePqSpendDigest({
    ...normalizedParams,
    vaultAddress: to,
    chainId,
  });
  const signature = signWotsDigest(
    { masterSeed: keypair.masterSeed, pubSeed, pqRoot },
    spendDigest,
  );
  const calldata = encodePqSpendCalldata(
    { ...normalizedParams, vaultAddress: to, chainId },
    pubSeed,
    signature,
  );

  return {
    spendDigest,
    pqRoot,
    pubSeed,
    signature,
    calldata,
    to,
    chainId,
    params: normalizedParams,
  };
}

// ============================================================================
// Arbitrary-32B CS23-Compatible 2-of-3 Share Split & Combine for WOTS+ Seeds
// ============================================================================

const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

function gfMul256(a: number, b: number): number {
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

function gfInv256(a: number): number {
  let res = 1;
  let b = a & 0xff;
  let e = 254;
  while (e > 0) {
    if (e & 1) res = gfMul256(res, b);
    b = gfMul256(b, b);
    e >>= 1;
  }
  return res;
}

function crc16Ccitt(bytes: Uint8Array, len: number): number {
  let crc = 0xffff;
  for (let i = 0; i < len; i++) {
    crc ^= ((bytes[i] ?? 0) & 0xff) << 8;
    for (let b = 0; b < 8; b++) {
      crc = (crc & 0x8000) !== 0 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
    }
  }
  return crc;
}

function encodeCrockfordExact35(bytes: Uint8Array): string {
  let out = '';
  let buffer = 0;
  let bits = 0;
  for (let i = 0; i < bytes.length; i++) {
    buffer = (buffer << 8) | (bytes[i] ?? 0);
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += CROCKFORD[(buffer >>> bits) & 31] ?? '0';
    }
  }
  return out;
}

/** Splits any arbitrary 32-byte WOTS+ masterSeed into 3 CS23-1/2/3- compatible 2-of-3 shares. */
export function splitWotsMasterSeedToShares(
  masterSeedHex: Hex | string,
  extraEntropy?: string,
): [string, string, string] {
  const secret = bytes32ToUint8(normalizeBytes32Hex(masterSeedHex, 'masterSeed'));
  const coeff = mixSeedWithEntropy(new Uint8Array(randomBytes(32)), extraEntropy);
  const shares: string[] = [];
  try {
    for (const x of [1, 2, 3] as const) {
      const payload = new Uint8Array(35);
      payload[0] = (1 << 4) | x;
      for (let i = 0; i < 32; i++) {
        payload[1 + i] = (secret[i] ?? 0) ^ gfMul256(coeff[i] ?? 0, x);
      }
      const crc = crc16Ccitt(payload, 33);
      payload[33] = (crc >> 8) & 0xff;
      payload[34] = crc & 0xff;
      const body = encodeCrockfordExact35(payload);
      const groups = body.match(/.{1,4}/g) ?? [body];
      shares.push(`CS23-${x}-${groups.join('-')}`);
      payload.fill(0);
    }
    return [shares[0] ?? '', shares[1] ?? '', shares[2] ?? ''];
  } finally {
    secret.fill(0);
    coeff.fill(0);
  }
}

/** Rebuilds any 32-byte WOTS+ masterSeed from at least 2 distinct CS23-1/2/3-... shares. */
export function combineSharesToWotsMasterSeed(sharesInput: readonly string[]): Hex {
  const parsed: Array<{ index: 1 | 2 | 3; data: Uint8Array }> = [];
  const seen = new Set<number>();
  for (const raw of sharesInput) {
    const p = parseRecoveryShare(raw);
    if (!p) {
      throw new Error('One of the CS23 backup shares failed checksum or format validation.');
    }
    if (seen.has(p.index)) {
      p.data.fill(0);
      continue;
    }
    seen.add(p.index);
    parsed.push({ index: p.index, data: p.data });
    if (parsed.length === 2) break;
  }
  if (parsed.length < 2) {
    for (const p of parsed) p.data.fill(0);
    throw new Error('At least 2 distinct valid CS23 backup shares are required.');
  }
  const s1 = parsed[0]!;
  const s2 = parsed[1]!;
  const out = new Uint8Array(32);
  try {
    const inv = gfInv256(s1.index ^ s2.index);
    const w1 = gfMul256(s2.index, inv);
    const w2 = gfMul256(s1.index, inv);
    for (let i = 0; i < 32; i++) {
      out[i] = gfMul256(s1.data[i] ?? 0, w1) ^ gfMul256(s2.data[i] ?? 0, w2);
    }
    return uint8ToBytes32(out);
  } finally {
    out.fill(0);
    s1.data.fill(0);
    s2.data.fill(0);
  }
}
