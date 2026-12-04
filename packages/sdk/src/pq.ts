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
import {
  combineSharesToBytes32,
  splitSecretBytes32ToShares2of3,
  splitSecretBytes32ToShares3of5,
} from './escape.js';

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
  opts?: { allowUnsafeReuse?: boolean },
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
    opts,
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
// Arbitrary-32B CS23 / CS35 Share Split & Combine for WOTS+ Seeds
// ============================================================================

/** Splits any arbitrary non-zero 32-byte WOTS+ masterSeed into 3 CS23-1/2/3- compatible 2-of-3 shares. */
export function splitWotsMasterSeedToShares(
  masterSeedHex: Hex | string,
  extraEntropy?: string,
): [string, string, string] {
  return splitSecretBytes32ToShares2of3(
    normalizeBytes32Hex(masterSeedHex, 'masterSeed'),
    undefined,
    extraEntropy,
  );
}

/** Splits any arbitrary non-zero 32-byte WOTS+ masterSeed into 5 CS35-1..5- compatible 3-of-5 shares. */
export function splitWotsMasterSeedToShares3of5(
  masterSeedHex: Hex | string,
  extraEntropy?: string,
  randomCoeffs64?: Uint8Array,
): [string, string, string, string, string] {
  return splitSecretBytes32ToShares3of5(
    normalizeBytes32Hex(masterSeedHex, 'masterSeed'),
    randomCoeffs64,
    extraEntropy,
  );
}

/** Rebuilds any 32-byte WOTS+ masterSeed from valid CS23 (2-of-3) or CS35 (3-of-5) shares. */
export function combineSharesToWotsMasterSeed(sharesInput: readonly string[] | string): Hex {
  return combineSharesToBytes32(sharesInput);
}
