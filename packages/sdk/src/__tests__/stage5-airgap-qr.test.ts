import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import vm from 'node:vm';
import { describe, expect, it } from 'vitest';
import {
  decodeFunctionData,
  getAddress,
  recoverAddress,
  type Address,
  type Hex,
} from 'viem';
import { privateKeyToAccount, privateKeyToAddress } from 'viem/accounts';
import {
  AIRGAP_REQ_PREFIX,
  AIRGAP_RES_PAGE_PREFIX,
  AIRGAP_RES_PREFIX,
  BASE_CHAIN_ID,
  CBBTC_BASE_ADDRESS,
  CRYPTO_SLIP_PQ_VAULT_V1_ABI,
  CRYPTO_SLIP_VAULT_V32_ABI,
  ISSUE_VAULT,
  MAX_UINT256,
  MAX_UINT32,
  MAX_UINT48,
  NARA_BASE_ADDRESS,
  USDC_BASE_ADDRESS,
  WATCH_ONLY_PREFIX,
  WotsKeyReuseError,
  ZERO_ADDRESS,
  ZERO_BYTES32,
  assemblePaginatedAirgapFrames,
  buildCashPermitTypedData,
  buildSplitPermitTypedData,
  combineRecoveryShares,
  combineSharesToBytes32,
  combineSharesToWotsMasterSeed,
  computePqSpendDigest,
  decodeAirgapRequestQr,
  decodeAirgapResponseQr,
  decodeUvarint,
  decodeWatchOnlyQr,
  deriveColdReserveEcdsaChild,
  deriveColdReserveWotsChild,
  deriveWatchOnlyQrFromSeed,
  encodeAirgapRequestQr,
  encodePaginatedAirgapFrames,
  encodeUvarint,
  encodeWatchOnlyQr,
  extractRecoveryShares,
  parsePaginatedAirgapFrame,
  parseRecoveryShare,
  reconstructAirgapApprovalCall,
  signAirgapRequestOffline,
  splitRecoveryKey2of3,
  splitRecoveryKey3of5,
  splitSecretBytes32ToShares,
  splitSecretBytes32ToShares2of3,
  splitSecretBytes32ToShares3of5,
  splitWotsMasterSeedToShares3of5,
  vaultAddress,
  verifyWotsSignature,
} from '../index.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../..');
const DEPLOY_ESCAPE_PATH = path.join(ROOT, 'deploy/escape/cryptoslip-escape.html');
const SDK_ESCAPE_PATH = path.join(ROOT, 'packages/sdk/escape/cryptoslip-escape.html');
const PUBLIC_ESCAPE_PATH = path.join(ROOT, 'client/public/cryptoslip-escape.html');
const SHA256SUMS_PATH = path.join(ROOT, 'deploy/escape/SHA256SUMS.txt');

interface EscapeHtmlQrMatrix {
  version: number;
  size: number;
  ecLevel: 'L' | 'M';
  mask: number;
  modules: Uint8Array;
}

interface EscapeHtmlApi {
  VAULTS: Record<string, { address: Address; deployBlock: number }>;
  splitRecoveryKey2of3: (pk: string, coeff?: unknown, extra?: string) => string[];
  splitRecoveryKey3of5: (pk: string, coeffs?: unknown, extra?: string) => string[];
  splitBytes32Shares2of3: (seed: string, coeff?: unknown, extra?: string) => string[];
  splitBytes32Shares3of5: (seed: string, coeffs?: unknown, extra?: string) => string[];
  splitSecretBytes32ToShares: (seed: string, scheme?: string, coeffs?: unknown, extra?: string) => string[];
  combineShares: (shares: string[] | string) => string;
  combineSharesBytes32: (shares: string[] | string) => string;
  parseShare: (raw: string) => { scheme: string; threshold: number; total: number; index: number; normalized: string } | null;
  extractShares: (txt: string) => string[];
  encodeUvarint: (val: bigint | number | string, label?: string) => Uint8Array;
  decodeUvarint: (bytes: Uint8Array, off: number, label?: string) => { value: bigint; nextOffset: number };
  deriveColdReserveEcdsaChild: (p: Record<string, unknown>) => {
    index: number;
    privateKey: Hex;
    address: Address;
    vaultAddress: Address;
    chainId: number;
  };
  deriveColdReserveWotsChild: (p: Record<string, unknown>) => {
    index: number;
    scheme: string;
    masterSeed: Hex;
    pubSeed: Hex;
    pqRoot: Hex;
    vaultAddress: Address;
    chainId: number;
  };
  encodeAirgapRequestQr: (p: Record<string, unknown>) => string;
  decodeAirgapRequestQr: (qr: string) => Record<string, unknown>;
  encodeAirgapResponseQr: (p: Record<string, unknown>) => string;
  decodeAirgapResponseQr: (qr: string) => Record<string, unknown>;
  encodePaginatedAirgapFrames: (qr: string, maxChunkChars?: number) => string[];
  parsePaginatedAirgapFrame: (raw: string) => { index: number; total: number; sid4: string; chunk: string };
  assemblePaginatedAirgapFrames: (frames: string[]) => string;
  signAirgapRequestOffline: (p: Record<string, unknown>) => {
    qrText: string;
    frames: string[];
    format: 'CS1' | 'CSRES1' | 'CSRES1P';
    mode: string;
    sourceIndex?: number;
    changeIndex?: number;
    signerAddress?: Address;
    pqRoot?: Hex;
    newChangeSigner?: Address;
    changePqRoot?: Hex;
    digest: Hex;
    calldata: Hex;
    to: Address;
  };
  reconstructAirgapApprovalCall: (qrOrFrames: string | string[], ctx?: Record<string, unknown>) => {
    format: string;
    mode: string;
    vault: string;
    to: Address;
    calldata: Hex;
    value: bigint;
    chainId: number;
    slipId: bigint;
    recipient?: Address;
    relayer: Address;
    deadline: bigint;
    digest?: Hex;
    recoveredClaimSigner?: Address;
    changeReceiver?: Address;
    newChangeSigner?: Address;
    changeIndex?: number;
    changePqRoot?: Hex;
  };
  encodeWatchOnlyQr: (p: Record<string, unknown>) => string;
  decodeWatchOnlyQr: (qr: string) => Record<string, unknown>;
  deriveWatchOnlyQrFromSeed: (p: Record<string, unknown>) => {
    qrText: string;
    decoded: {
      kind: 'ecdsa' | 'pq' | 'dual';
      vault: string;
      chainId: number;
      ecdsaVaultAddress?: Address;
      pqVaultAddress?: Address;
      startIndex: number;
      ecdsaAddresses: Address[];
      pqRoots: Hex[];
      crc16: number;
    };
  };
  encodeQrMatrix: (text: string, ecPref?: 'auto' | 'L' | 'M') => EscapeHtmlQrMatrix;
  renderQrSvg: (text: string, opts?: { ecLevel?: 'auto' | 'L' | 'M'; margin?: number; sizePx?: number; label?: string }) => string;
  decodeQrImageData: (rgba: Uint8ClampedArray, w: number, h: number) => string | null;
}

function loadEscapeHtmlVm(): { html: string; api: EscapeHtmlApi } {
  const htmlPath = fs.existsSync(DEPLOY_ESCAPE_PATH) ? DEPLOY_ESCAPE_PATH : SDK_ESCAPE_PATH;
  const html = fs.readFileSync(htmlPath, 'utf8');
  const scriptMatches = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)];
  if (scriptMatches.length !== 1 || !scriptMatches[0]?.[1]) {
    throw new Error(`Expected exactly 1 inline <script> in ${htmlPath}`);
  }
  const sandbox: Record<string, unknown> = {
    TextEncoder,
    TextDecoder,
    Uint8Array,
    Uint8ClampedArray,
    Int32Array,
    Uint32Array,
    Float32Array,
    Float64Array,
    DataView,
    Array,
    Math,
    BigInt,
    Number,
    String,
    RegExp,
    Error,
    JSON,
    URLSearchParams,
    atob,
    btoa,
    crypto: globalThis.crypto,
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(scriptMatches[0][1], sandbox);
  const api = sandbox.__CRYPTOSLIP_ESCAPE__ as EscapeHtmlApi | undefined;
  if (!api) throw new Error('__CRYPTOSLIP_ESCAPE__ missing from HTML VM.');
  return { html, api };
}

function rasterizeQrMatrix(
  matrix: { size: number; modules: Uint8Array },
  scale = 3,
  margin = 4,
  inverted = false,
): { rgba: Uint8ClampedArray; dim: number } {
  const dim = (matrix.size + margin * 2) * scale;
  const rgba = new Uint8ClampedArray(dim * dim * 4);
  const bg = inverted ? 0 : 255;
  const fg = inverted ? 255 : 0;
  for (let i = 0; i < rgba.length; i += 4) {
    rgba[i] = bg;
    rgba[i + 1] = bg;
    rgba[i + 2] = bg;
    rgba[i + 3] = 255;
  }
  for (let r = 0; r < matrix.size; r++) {
    for (let c = 0; c < matrix.size; c++) {
      if (!matrix.modules[r * matrix.size + c]) continue;
      for (let dr = 0; dr < scale; dr++) {
        for (let dc = 0; dc < scale; dc++) {
          const px = ((r + margin) * scale + dr) * dim + ((c + margin) * scale + dc);
          rgba[px * 4] = fg;
          rgba[px * 4 + 1] = fg;
          rgba[px * 4 + 2] = fg;
        }
      }
    }
  }
  return { rgba, dim };
}

const TEST_MASTER_SEED =
  '0x7f19c2a4d09b8e112233445566778899aabbccddeeff00112233445566778899' as const satisfies Hex;
const TEST_ECDSA_KEY =
  '0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318' as const satisfies Hex;
const TEST_RECIPIENT = getAddress('0x1111111111111111111111111111111111111111');
const TEST_RELAYER = getAddress('0x3333333333333333333333333333333333333333');
const TEST_PQ_VAULT = getAddress('0x4444444444444444444444444444444444444444');
const TEST_CUSTOM_CHANGE = getAddress('0x5555555555555555555555555555555555555555');
const V33_VAULT = vaultAddress('v33');
const V32_VAULT = vaultAddress('v32');

describe('Stage 5.B SDK & Offline Escape HTML: Two-Phone Air-Gap QR Bridge, CS35 & Embedded QR Engine', () => {
  const { html, api } = loadEscapeHtmlVm();

  describe('1. CS23 (2-of-3) & CS35 (3-of-5) Shamir Shares + PQ Master Seed Parity', () => {
    it('preserves CS23 2-of-3 backward compatibility across SDK and HTML VM', () => {
      const shares = splitRecoveryKey2of3(TEST_ECDSA_KEY);
      expect(shares).toHaveLength(3);
      for (const s of shares) {
        expect(parseRecoveryShare(s)?.scheme).toBe('CS23');
        expect(api.parseShare(s)?.scheme).toBe('CS23');
      }
      for (const [i, j] of [[0, 1], [0, 2], [1, 2]] as const) {
        expect(combineRecoveryShares([shares[i]!, shares[j]!]).toLowerCase()).toBe(TEST_ECDSA_KEY);
        expect(api.combineShares([shares[i]!, shares[j]!]).toLowerCase()).toBe(TEST_ECDSA_KEY);
      }
    });

    it('reconstructs all C(5,3)=10 triples of CS35 identically between SDK and HTML VM', () => {
      const shares = splitRecoveryKey3of5(TEST_ECDSA_KEY);
      expect(shares).toHaveLength(5);
      shares.forEach((s, idx) => {
        const parsed = parseRecoveryShare(s);
        expect(parsed).not.toBeNull();
        expect(parsed?.scheme).toBe('CS35');
        expect(parsed?.threshold).toBe(3);
        expect(parsed?.total).toBe(5);
        expect(parsed?.index).toBe(idx + 1);
      });

      let tripleCount = 0;
      for (let a = 0; a < 5; a++) {
        for (let b = a + 1; b < 5; b++) {
          for (let c = b + 1; c < 5; c++) {
            tripleCount++;
            const subset = [shares[c]!, shares[a]!, shares[b]!];
            expect(combineRecoveryShares(subset).toLowerCase()).toBe(TEST_ECDSA_KEY);
            expect(api.combineShares(subset).toLowerCase()).toBe(TEST_ECDSA_KEY);
          }
        }
      }
      expect(tripleCount).toBe(10);

      // HTML VM generated CS35 shares also reconstruct cleanly in SDK
      const vmShares = api.splitRecoveryKey3of5(TEST_ECDSA_KEY);
      expect(vmShares).toHaveLength(5);
      expect(combineRecoveryShares([vmShares[0]!, vmShares[2]!, vmShares[4]!]).toLowerCase()).toBe(TEST_ECDSA_KEY);
      const extracted = extractRecoveryShares(vmShares.join('  \n  '));
      expect(extracted).toHaveLength(5);
      expect(extracted.map((x) => parseRecoveryShare(x)?.normalized)).toEqual(vmShares);
    });

    it('rejects <3 CS35 shares, scheme mixing (CS23+CS35), corrupt 4th share, and conflicting duplicate index', () => {
      const shares23 = splitSecretBytes32ToShares2of3(TEST_MASTER_SEED);
      const shares35 = splitSecretBytes32ToShares3of5(TEST_MASTER_SEED);

      expect(() => combineSharesToBytes32([shares35[0]!, shares35[1]!])).toThrow(/at least 3/i);
      expect(() => api.combineSharesBytes32([shares35[0]!, shares35[1]!])).toThrow(/at least 3/i);

      // Mix CS23 + CS35
      expect(() => combineSharesToBytes32([shares23[0]!, shares35[1]!, shares35[2]!])).toThrow(/mix/i);
      expect(() => api.combineSharesBytes32([shares23[0]!, shares35[1]!, shares35[2]!])).toThrow(/mix/i);

      // Corrupt 4th share fails Lagrange consistency check
      const clean4 = shares35.slice(0, 4);
      expect(combineSharesToBytes32(clean4).toLowerCase()).toBe(TEST_MASTER_SEED);
      const otherShares = splitSecretBytes32ToShares3of5(
        '0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      );
      expect(() => combineSharesToBytes32([shares35[0]!, shares35[1]!, shares35[2]!, otherShares[3]!])).toThrow(
        /same recovery secret|inconsistent|corrupted/i,
      );
      expect(() =>
        api.combineSharesBytes32([shares35[0]!, shares35[1]!, shares35[2]!, otherShares[3]!]),
      ).toThrow(/same recovery secret|inconsistent|corrupted/i);

      // Conflicting duplicate index
      expect(() => combineSharesToBytes32([shares35[0]!, otherShares[0]!, shares35[1]!, shares35[2]!])).toThrow(
        /conflicting/i,
      );
    });

    it('round-trips arbitrary 32-byte WOTS+ masterSeed with CS35 across pq.ts and HTML VM', () => {
      const pqShares = splitWotsMasterSeedToShares3of5(TEST_MASTER_SEED);
      expect(pqShares).toHaveLength(5);
      expect(combineSharesToWotsMasterSeed([pqShares[1]!, pqShares[3]!, pqShares[4]!])).toBe(TEST_MASTER_SEED);
      const sdkB32 = splitSecretBytes32ToShares(TEST_MASTER_SEED, 'CS35');
      expect(combineSharesToWotsMasterSeed([sdkB32[0]!, sdkB32[2]!, sdkB32[3]!])).toBe(TEST_MASTER_SEED);
      const vmB32 = api.splitSecretBytes32ToShares(TEST_MASTER_SEED, 'CS35');
      expect(combineSharesToWotsMasterSeed([vmB32[0]!, vmB32[1]!, vmB32[4]!])).toBe(TEST_MASTER_SEED);
    });
  });

  describe('2. Safeguard #1: Strictly BigInt Binary uvarint (LEB128) & uint48 Boundaries', () => {
    it('encodes & decodes 0n, 127n, 128n, 100,000 ETH (10^23), and MAX_UINT256 with SDK<->HTML parity', () => {
      const cases = [0n, 1n, 127n, 128n, 100_000n * 10n ** 18n, 1n << 200n, MAX_UINT256];
      for (const v of cases) {
        const sdkEnc = encodeUvarint(v);
        const vmEnc = api.encodeUvarint(v);
        expect(Array.from(sdkEnc)).toEqual(Array.from(vmEnc));
        expect(decodeUvarint(sdkEnc, 0).value).toBe(v);
        expect(api.decodeUvarint(vmEnc, 0).value).toBe(v);
      }
    });

    it('rejects non-canonical trailing 0x00 bytes, 38-byte overflows, and invalid uint48 deadlines', () => {
      // Non-canonical trailing zero byte: [0x80, 0x00]
      expect(() => decodeUvarint(Uint8Array.from([0x80, 0x00]), 0)).toThrow(/trailing zero|non-canonical/i);
      expect(() => api.decodeUvarint(Uint8Array.from([0x80, 0x00]), 0)).toThrow(/trailing zero|non-canonical/i);

      // 38-byte overflow (> MAX_UINT256)
      const tooLong = new Uint8Array(38).fill(0x81);
      tooLong[37] = 0x01;
      expect(() => decodeUvarint(tooLong, 0)).toThrow();
      expect(() => api.decodeUvarint(tooLong, 0)).toThrow();

      // 37-byte >256-bit high nibble overflow (0x10 at byte index 36 -> bit 256)
      const highBitOverflow = new Uint8Array(37).fill(0x80);
      highBitOverflow[36] = 0x10;
      expect(() => decodeUvarint(highBitOverflow, 0)).toThrow(/overflows uint256/i);

      // Request QR encoding 100,000 ETH (10^23 wei) + non-zero 64-bit+ slipId
      const bigAmount = 100_000n * 10n ** 18n;
      const bigSlipId = (1n << 96n) + 77n;
      const reqQr = encodeAirgapRequestQr({
        mode: 'v32_cash',
        vault: ISSUE_VAULT,
        slipId: bigSlipId,
        asset: 'ETH',
        slipAmount: bigAmount,
        nonce: 9n,
        recipient: TEST_RECIPIENT,
        deadline: MAX_UINT48,
      });
      const decodedSdk = decodeAirgapRequestQr(reqQr);
      const decodedVm = api.decodeAirgapRequestQr(reqQr);
      expect(decodedSdk.slipId).toBe(bigSlipId);
      expect(decodedSdk.slipAmount).toBe(bigAmount);
      expect(decodedSdk.deadline).toBe(MAX_UINT48);
      expect(decodedVm.slipAmount).toBe(bigAmount);

      // Deadline > MAX_UINT48 rejected; deadline = 0n rejected for EIP-712, accepted for pq_spend
      expect(() =>
        encodeAirgapRequestQr({
          mode: 'v32_cash',
          slipId: 1n,
          slipAmount: 1000n,
          recipient: TEST_RECIPIENT,
          deadline: MAX_UINT48 + 1n,
        }),
      ).toThrow(/uint48/i);
      expect(() =>
        encodeAirgapRequestQr({
          mode: 'v32_cash',
          slipId: 1n,
          slipAmount: 1000n,
          recipient: TEST_RECIPIENT,
          deadline: 0n,
        }),
      ).toThrow(/deadline/i);

      const pqPerpetual = encodeAirgapRequestQr({
        mode: 'pq_spend',
        vault: 'pq_v1',
        vaultAddress: TEST_PQ_VAULT,
        slipId: 5n,
        asset: 'USDC',
        slipAmount: 50_000_000n,
        payoutAmount: 50_000_000n,
        recipient: TEST_RECIPIENT,
        deadline: 0n,
      });
      expect(decodeAirgapRequestQr(pqPerpetual).deadline).toBe(0n);
    });
  });

  describe('3. Safeguard #2: Collision-Free Deterministic Cold Reserve, changeIndex & CSWATCH1', () => {
    it('derives identical ECDSA (0..31) and WOTS+ (0..15) children across SDK and HTML VM', () => {
      for (let i = 0; i < 32; i++) {
        const sdkE = deriveColdReserveEcdsaChild({ masterSeed: TEST_MASTER_SEED, vaultAddress: V33_VAULT, index: i });
        const vmE = api.deriveColdReserveEcdsaChild({ masterSeed: TEST_MASTER_SEED, vaultAddress: V33_VAULT, index: i });
        expect(sdkE.privateKey).toBe(vmE.privateKey);
        expect(sdkE.address).toBe(vmE.address);
      }
      for (let i = 0; i < 16; i++) {
        const sdkW = deriveColdReserveWotsChild({ masterSeed: TEST_MASTER_SEED, vaultAddress: TEST_PQ_VAULT, index: i });
        const vmW = api.deriveColdReserveWotsChild({ masterSeed: TEST_MASTER_SEED, vaultAddress: TEST_PQ_VAULT, index: i });
        expect(sdkW.masterSeed).toBe(vmW.masterSeed);
        expect(sdkW.pubSeed).toBe(vmW.pubSeed);
        expect(sdkW.pqRoot).toBe(vmW.pqRoot);
      }
    });

    it('enforces explicit non-consecutive changeIndex and refuses source==change index collisions', async () => {
      const src2 = deriveColdReserveEcdsaChild({ masterSeed: TEST_MASTER_SEED, vaultAddress: V33_VAULT, index: 2 });
      const chg7 = deriveColdReserveEcdsaChild({ masterSeed: TEST_MASTER_SEED, vaultAddress: V33_VAULT, index: 7 });

      // Non-consecutive split (source #2 -> change #7)
      const splitReq = encodeAirgapRequestQr({
        mode: 'v32_split',
        vault: 'v33',
        slipId: 88n,
        asset: 'USDC',
        slipAmount: 100_000_000n,
        payoutAmount: 25_000_000n,
        nonce: 3n,
        recipient: TEST_RECIPIENT,
        deadline: 1_950_000_000n,
        sourceIndexHint: 2,
        changeIndex: 7,
        expectedClaimSigner: src2.address,
      });
      const signed = await signAirgapRequestOffline({ request: splitReq, masterSeed: TEST_MASTER_SEED });
      expect(signed.sourceIndex).toBe(2);
      expect(signed.changeIndex).toBe(7);
      expect(signed.newChangeSigner).toBe(chg7.address);

      // Collision refused when sourceIndexHint === changeIndex at request encoding
      expect(() =>
        encodeAirgapRequestQr({
          mode: 'v32_split',
          vault: 'v33',
          slipId: 88n,
          slipAmount: 100_000_000n,
          payoutAmount: 25_000_000n,
          nonce: 3n,
          recipient: TEST_RECIPIENT,
          deadline: 1_950_000_000n,
          sourceIndexHint: 5,
          changeIndex: 5,
        }),
      ).toThrow(/changeIndex/);

      // Collision ALSO refused at offline signing even without sourceIndexHint (scanner resolves index 2)
      const splitReqNoHint = encodeAirgapRequestQr({
        mode: 'v32_split',
        vault: 'v33',
        slipId: 88n,
        slipAmount: 100_000_000n,
        payoutAmount: 25_000_000n,
        nonce: 3n,
        recipient: TEST_RECIPIENT,
        deadline: 1_950_000_000n,
        changeIndex: 2,
        expectedClaimSigner: src2.address,
      });
      await expect(
        signAirgapRequestOffline({ request: splitReqNoHint, masterSeed: TEST_MASTER_SEED }),
      ).rejects.toThrow(/cannot equal sourceIndex|equal/i);
      expect(() => api.signAirgapRequestOffline({ request: splitReqNoHint, masterSeed: TEST_MASTER_SEED })).toThrow(
        /source index/i,
      );
    });

    it('builds CSWATCH1 discovery QR with 32 ECDSA, 16+16 dual, startIndex=32 paging, and ZERO secret leakage', () => {
      const ecdsaWatch = deriveWatchOnlyQrFromSeed({ masterSeed: TEST_MASTER_SEED, kind: 'ecdsa', vault: 'v33' });
      const vmEcdsaWatch = api.deriveWatchOnlyQrFromSeed({ masterSeed: TEST_MASTER_SEED, kind: 'ecdsa', vault: 'v33' });
      expect(ecdsaWatch.qrText.startsWith(WATCH_ONLY_PREFIX)).toBe(true);
      expect(ecdsaWatch.qrText).toBe(vmEcdsaWatch.qrText);
      expect(ecdsaWatch.decoded.ecdsaAddresses).toHaveLength(32);
      expect(ecdsaWatch.decoded.pqRoots).toHaveLength(0);
      expect(ecdsaWatch.decoded.startIndex).toBe(0);

      const dualPaged = deriveWatchOnlyQrFromSeed({
        masterSeed: TEST_MASTER_SEED,
        kind: 'dual',
        vault: 'v33',
        pqVaultAddress: TEST_PQ_VAULT,
        startIndex: 32,
      });
      const vmDualPaged = api.deriveWatchOnlyQrFromSeed({
        masterSeed: TEST_MASTER_SEED,
        kind: 'dual',
        vault: 'v33',
        pqVaultAddress: TEST_PQ_VAULT,
        startIndex: 32,
      });
      expect(dualPaged.qrText).toBe(vmDualPaged.qrText);
      expect(dualPaged.decoded.ecdsaAddresses).toHaveLength(16);
      expect(dualPaged.decoded.pqRoots).toHaveLength(16);
      expect(dualPaged.decoded.startIndex).toBe(32);
      expect(dualPaged.decoded.pqRoots[0]).toBe(
        deriveColdReserveWotsChild({ masterSeed: TEST_MASTER_SEED, vaultAddress: TEST_PQ_VAULT, index: 32 }).pqRoot,
      );

      // Watch QR round-trip encode -> decode preserves arbitrary custom sets
      const reencoded = encodeWatchOnlyQr({
        kind: 'pq',
        vault: 'pq_v1',
        pqVaultAddress: TEST_PQ_VAULT,
        startIndex: 64,
        pqRoots: [dualPaged.decoded.pqRoots[0]!],
      });
      expect(decodeWatchOnlyQr(reencoded).pqRoots).toEqual([dualPaged.decoded.pqRoots[0]!]);

      // Security check: master seed & derived child private keys NEVER appear in CSWATCH1 or CSREQ1
      const req = encodeAirgapRequestQr({
        mode: 'v32_cash',
        vault: 'v33',
        slipId: 9n,
        slipAmount: 10_000_000n,
        recipient: TEST_RECIPIENT,
        deadline: 1_900_000_000n,
      });
      const child0 = deriveColdReserveEcdsaChild({ masterSeed: TEST_MASTER_SEED, vaultAddress: V33_VAULT, index: 0 });
      const b64Seed = Buffer.from(TEST_MASTER_SEED.slice(2), 'hex').toString('base64url');
      const b64ChildPk = Buffer.from(child0.privateKey.slice(2), 'hex').toString('base64url');
      for (const publicQr of [ecdsaWatch.qrText, dualPaged.qrText, req]) {
        expect(publicQr).not.toContain(b64Seed.slice(0, 12));
        expect(publicQr).not.toContain(b64ChildPk.slice(0, 12));
      }
    });
  });

  describe('4. Safeguard #3: WOTS+ One-Time Safety Across Stateless Sessions (deadline=0n)', () => {
    it('supports idempotent re-signing of identical pq_spend (deadline=0n) and blocks differing digest reuse', async () => {
      const w0 = deriveColdReserveWotsChild({ masterSeed: TEST_MASTER_SEED, vaultAddress: TEST_PQ_VAULT, index: 0 });
      const w3 = deriveColdReserveWotsChild({ masterSeed: TEST_MASTER_SEED, vaultAddress: TEST_PQ_VAULT, index: 3 });

      const pqReqSame = encodeAirgapRequestQr({
        mode: 'pq_spend',
        vault: 'pq_v1',
        vaultAddress: TEST_PQ_VAULT,
        slipId: 12n,
        asset: 'USDC',
        slipAmount: 50_000_000n,
        payoutAmount: 20_000_000n,
        relayerFee: 500_000n,
        recipient: TEST_RECIPIENT,
        relayer: TEST_RELAYER,
        deadline: 0n,
        sourceIndexHint: 0,
        changeIndex: 3,
        expectedPqRoot: w0.pqRoot,
      });

      // Sign twice idempotently in SDK (simulating stateless re-sign after battery drop)
      const first = await signAirgapRequestOffline({ request: pqReqSame, masterSeed: TEST_MASTER_SEED });
      const second = await signAirgapRequestOffline({ request: pqReqSame, masterSeed: TEST_MASTER_SEED });
      expect(first.format).toBe('CSRES1P');
      expect(first.changePqRoot).toBe(w3.pqRoot);
      expect(second.digest).toBe(first.digest);
      expect(second.qrText).toBe(first.qrText);

      // HTML VM produces the exact same perpetual WOTS+ digest & CSRES1P frames
      const vmSigned = api.signAirgapRequestOffline({ request: pqReqSame, masterSeed: TEST_MASTER_SEED });
      expect(vmSigned.digest).toBe(first.digest);
      expect(vmSigned.qrText).toBe(first.qrText);

      // Signing a DIFFERENT payout/recipient with the SAME WOTS+ slot #0 must throw WotsKeyReuseError
      const pqReqDiff = encodeAirgapRequestQr({
        mode: 'pq_spend',
        vault: 'pq_v1',
        vaultAddress: TEST_PQ_VAULT,
        slipId: 12n,
        asset: 'USDC',
        slipAmount: 50_000_000n,
        payoutAmount: 21_000_000n,
        relayerFee: 500_000n,
        recipient: TEST_RECIPIENT,
        relayer: TEST_RELAYER,
        deadline: 0n,
        sourceIndexHint: 0,
        changeIndex: 3,
        expectedPqRoot: w0.pqRoot,
      });
      await expect(
        signAirgapRequestOffline({ request: pqReqDiff, masterSeed: TEST_MASTER_SEED }),
      ).rejects.toThrow(WotsKeyReuseError);
      expect(() =>
        api.signAirgapRequestOffline({ request: pqReqDiff, masterSeed: TEST_MASTER_SEED }),
      ).toThrow(/reuse/i);

      // Explicit override allows test vector generation when requested
      const forced = await signAirgapRequestOffline({
        request: pqReqDiff,
        masterSeed: TEST_MASTER_SEED,
        allowUnsafeWotsReuse: true,
      });
      expect(forced.digest).not.toBe(first.digest);
    });
  });

  describe('5. Safeguard #5: Relayer Field Parity (SIG-02) & Non-Default domainVersion Guard', () => {
    it('emits CS1 for open default v32_cash and preserves pinned relayer / custom domainVersion via CSRES1', async () => {
      const child0 = deriveColdReserveEcdsaChild({ masterSeed: TEST_MASTER_SEED, vaultAddress: V33_VAULT, index: 0 });
      const dl = 1_920_000_000n;

      // A. Open permit (relayer = ZERO_ADDRESS, default domainVersion='3', slipId <= MAX_UINT32) -> CS1; > MAX_UINT32 -> CSRES1
      const maxU32Req = encodeAirgapRequestQr({
        mode: 'v32_cash',
        vault: 'v33',
        slipId: MAX_UINT32,
        asset: 'USDC',
        slipAmount: 10_000_000n,
        nonce: 2n,
        recipient: TEST_RECIPIENT,
        relayer: ZERO_ADDRESS,
        deadline: MAX_UINT32,
        sourceIndexHint: 0,
      });
      expect((await signAirgapRequestOffline({ request: maxU32Req, masterSeed: TEST_MASTER_SEED })).format).toBe('CS1');

      const aboveU32Req = encodeAirgapRequestQr({
        mode: 'v32_cash',
        vault: 'v33',
        slipId: MAX_UINT32 + 1n,
        asset: 'USDC',
        slipAmount: 10_000_000n,
        nonce: 2n,
        recipient: TEST_RECIPIENT,
        relayer: ZERO_ADDRESS,
        deadline: dl,
        sourceIndexHint: 0,
      });
      expect((await signAirgapRequestOffline({ request: aboveU32Req, masterSeed: TEST_MASTER_SEED })).format).toBe(
        'CSRES1',
      );

      const openReq = encodeAirgapRequestQr({
        mode: 'v32_cash',
        vault: 'v33',
        slipId: 501n,
        asset: 'USDC',
        slipAmount: 10_000_000n,
        nonce: 2n,
        recipient: TEST_RECIPIENT,
        relayer: ZERO_ADDRESS,
        deadline: dl,
        sourceIndexHint: 0,
        expectedClaimSigner: child0.address,
      });
      const openRes = await signAirgapRequestOffline({ request: openReq, masterSeed: TEST_MASTER_SEED });
      expect(openRes.format).toBe('CS1');

      const reconOpen = await reconstructAirgapApprovalCall(openRes.qrText, {
        slipNonce: 2n,
        expectedClaimSigner: child0.address,
      });
      expect(reconOpen.format).toBe('CS1');
      expect(reconOpen.relayer).toBe(ZERO_ADDRESS);
      expect(reconOpen.recoveredClaimSigner).toBe(child0.address);
      expect(reconOpen.relayEndpoint).toBe('/api/relay/cash');
      expect(reconOpen.relayBody).toMatchObject({
        vault: V33_VAULT,
        slipId: '501',
        recipient: TEST_RECIPIENT,
        relayer: ZERO_ADDRESS,
        deadline: dl.toString(),
      });

      // B. Pinned non-zero relayer -> CSRES1 (never CS1), preserving relayer in calldata & relayBody
      const pinnedReq = encodeAirgapRequestQr({
        mode: 'v32_cash',
        vault: 'v33',
        slipId: 502n,
        asset: 'USDC',
        slipAmount: 10_000_000n,
        nonce: 4n,
        recipient: TEST_RECIPIENT,
        relayer: TEST_RELAYER,
        deadline: dl,
        sourceIndexHint: 0,
        expectedClaimSigner: child0.address,
      });
      const pinnedSdk = await signAirgapRequestOffline({ request: pinnedReq, masterSeed: TEST_MASTER_SEED });
      const pinnedVm = api.signAirgapRequestOffline({ request: pinnedReq, masterSeed: TEST_MASTER_SEED });
      expect(pinnedSdk.format).toBe('CSRES1');
      expect(pinnedVm.qrText).toBe(pinnedSdk.qrText);

      const expectedCashTd = buildCashPermitTypedData({
        slipId: 502n,
        recipient: TEST_RECIPIENT,
        relayer: TEST_RELAYER,
        nonce: 4n,
        deadline: dl,
        vault: 'v33',
      });
      expect(pinnedSdk.digest).toBe(expectedCashTd.digest);

      const reconPinnedSdk = await reconstructAirgapApprovalCall(pinnedVm.qrText, {
        slipNonce: 4n,
        expectedClaimSigner: child0.address,
      });
      const reconPinnedVm = api.reconstructAirgapApprovalCall(pinnedSdk.qrText, {
        slipNonce: 4n,
        expectedClaimSigner: child0.address,
      });
      expect(reconPinnedSdk.relayer).toBe(TEST_RELAYER);
      expect(reconPinnedVm.relayer).toBe(TEST_RELAYER);
      expect(reconPinnedSdk.calldata).toBe(reconPinnedVm.calldata);
      expect(reconPinnedSdk.relayBody?.relayer).toBe(TEST_RELAYER);

      const decodedCall = decodeFunctionData({
        abi: CRYPTO_SLIP_VAULT_V32_ABI,
        data: reconPinnedSdk.calldata,
      });
      expect(decodedCall.functionName).toBe('cashWithPermit');
      expect(decodedCall.args?.[2]).toBe(TEST_RELAYER);

      // C. Non-default domainVersion='2' on v33 -> must NOT emit CS1 (would drop domainVersion), must emit CSRES1
      const v2DomReq = encodeAirgapRequestQr({
        mode: 'v32_cash',
        vault: 'v33',
        domainVersion: '2',
        slipId: 503n,
        asset: 'USDC',
        slipAmount: 10_000_000n,
        nonce: 1n,
        recipient: TEST_RECIPIENT,
        relayer: ZERO_ADDRESS,
        deadline: dl,
        sourceIndexHint: 0,
      });
      const v2Sdk = await signAirgapRequestOffline({ request: v2DomReq, masterSeed: TEST_MASTER_SEED });
      const v2Vm = api.signAirgapRequestOffline({ request: v2DomReq, masterSeed: TEST_MASTER_SEED });
      expect(v2Sdk.format).toBe('CSRES1');
      expect(v2Vm.format).toBe('CSRES1');
      const reconV2 = await reconstructAirgapApprovalCall(v2Sdk.qrText, {
        slipNonce: 1n,
        expectedClaimSigner: child0.address,
      });
      expect(reconV2.recoveredClaimSigner).toBe(child0.address);

      // D. v32_split with pinned relayer + custom changeReceiver preserves every field in calldata & relayBody
      const chg4 = deriveColdReserveEcdsaChild({ masterSeed: TEST_MASTER_SEED, vaultAddress: V33_VAULT, index: 4 });
      const splitReq = encodeAirgapRequestQr({
        mode: 'v32_split',
        vault: 'v33',
        slipId: 504n,
        asset: 'USDC',
        slipAmount: 80_000_000n,
        payoutAmount: 30_000_000n,
        nonce: 6n,
        recipient: TEST_RECIPIENT,
        relayer: TEST_RELAYER,
        changeReceiver: TEST_CUSTOM_CHANGE,
        deadline: dl,
        sourceIndexHint: 0,
        changeIndex: 4,
      });
      const splitSigned = await signAirgapRequestOffline({ request: splitReq, masterSeed: TEST_MASTER_SEED });
      const splitTd = buildSplitPermitTypedData({
        slipId: 504n,
        paymentAmount: 30_000_000n,
        merchant: TEST_RECIPIENT,
        changeReceiver: TEST_CUSTOM_CHANGE,
        newChangeSigner: chg4.address,
        relayer: TEST_RELAYER,
        nonce: 6n,
        deadline: dl,
        vault: 'v33',
      });
      expect(splitSigned.digest).toBe(splitTd.digest);

      const reconSplit = await reconstructAirgapApprovalCall(splitSigned.qrText, {
        slipNonce: 6n,
        expectedClaimSigner: child0.address,
      });
      expect(reconSplit.relayEndpoint).toBe('/api/relay/split');
      expect(reconSplit.relayBody).toMatchObject({
        vault: V33_VAULT,
        slipId: '504',
        paymentAmount: '30000000',
        merchant: TEST_RECIPIENT,
        changeReceiver: TEST_CUSTOM_CHANGE,
        newChangeSigner: chg4.address,
        relayer: TEST_RELAYER,
        deadline: dl.toString(),
      });
    });
  });

  describe('6. Pure-JS ISO/IEC 18004 SVG QR Encoder + Embedded Patched jsQR Decoder (V1..V40)', () => {
    it('renders compliant #000000/#ffffff SVG with margin >= 4 and zero center logos', () => {
      const svg = api.renderQrSvg('CSWATCH1:TEST', { margin: 2, sizePx: 220, label: 'Watch QR' });
      expect(svg).toContain('fill="#ffffff"');
      expect(svg).toContain('fill="#000000"');
      expect(svg).toContain('<rect width="');
      expect(svg).not.toMatch(/<image\b|<circle\b|logo/i);
      // margin clamped to >= 4: V1 size 21 -> viewBox 0 0 29 29
      expect(svg).toContain('viewBox="0 0 29 29"');
    });

    it('round-trips CS23, CS35, CSREQ1, CS1, CSRES1, CSRES1P, CSWATCH1, V23-L & V1..V40 normal+inverted through jsQR', async () => {
      const cs35 = splitRecoveryKey3of5(TEST_ECDSA_KEY);
      const watch32 = deriveWatchOnlyQrFromSeed({ masterSeed: TEST_MASTER_SEED, kind: 'ecdsa', vault: 'v33' });
      const watchDual = deriveWatchOnlyQrFromSeed({
        masterSeed: TEST_MASTER_SEED,
        kind: 'dual',
        vault: 'v33',
        pqVaultAddress: TEST_PQ_VAULT,
      });
      const reqSplit = encodeAirgapRequestQr({
        mode: 'v32_split',
        vault: 'v32',
        slipId: 999n,
        asset: CBBTC_BASE_ADDRESS,
        slipAmount: 100_000_000n,
        payoutAmount: 25_000_000n,
        nonce: 1n,
        recipient: TEST_RECIPIENT,
        relayer: ZERO_ADDRESS,
        deadline: 1_950_000_000n,
        sourceIndexHint: 0,
        changeIndex: 1,
      });
      const resCash = await signAirgapRequestOffline({
        request: encodeAirgapRequestQr({
          mode: 'v32_cash',
          vault: 'v33',
          slipId: 123n,
          asset: NARA_BASE_ADDRESS,
          slipAmount: 1_000_000_000_000_000_000n,
          nonce: 0n,
          recipient: TEST_RECIPIENT,
          relayer: TEST_RELAYER,
          deadline: 1_950_000_000n,
        }),
        directPrivateKey: TEST_ECDSA_KEY,
      });

      const realPayloads = [
        splitRecoveryKey2of3(TEST_ECDSA_KEY)[0]!,
        cs35[0]!,
        reqSplit,
        resCash.qrText,
        watch32.qrText,
        watchDual.qrText,
      ];

      for (const p of realPayloads) {
        const mat = api.encodeQrMatrix(p, 'auto');
        const norm = rasterizeQrMatrix(mat, 3, 4, false);
        expect(api.decodeQrImageData(norm.rgba, norm.dim, norm.dim)).toBe(p);
        const inv = rasterizeQrMatrix(mat, 3, 4, true);
        expect(api.decodeQrImageData(inv.rgba, inv.dim, inv.dim)).toBe(p);
      }

      // Non-repeating byte payload specifically targeting ISO Version 23 EC Level L
      // (catches upstream jsQR@1.4.0 [6,30,54,74,102] vs ISO [6,30,54,78,102] alignment bug)
      const alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
      let v23Payload = 'cswatch1:';
      for (let i = 0; i < 1010; i++) v23Payload += alpha[(i * 37 + 13) % alpha.length]!;
      const q23 = api.encodeQrMatrix(v23Payload, 'L');
      expect(q23.version).toBe(23);
      expect(q23.ecLevel).toBe('L');
      const r23Norm = rasterizeQrMatrix(q23, 3, 4, false);
      expect(api.decodeQrImageData(r23Norm.rgba, r23Norm.dim, r23Norm.dim)).toBe(v23Payload);
      const r23Inv = rasterizeQrMatrix(q23, 3, 4, true);
      expect(api.decodeQrImageData(r23Inv.rgba, r23Inv.dim, r23Inv.dim)).toBe(v23Payload);

      // Optional cross-check vs client's qrcode package when present in monorepo
      const qrcodeEntry = path.join(ROOT, 'client/node_modules/qrcode/lib/index.js');
      if (fs.existsSync(qrcodeEntry)) {
        const mod = (await import(pathToFileURL(qrcodeEntry).href)) as {
          default: { create: (data: unknown, opts: unknown) => { version: number; modules: { data: Uint8Array } } };
        };
        const ref = mod.default.create([{ data: v23Payload, mode: 'byte' }], { errorCorrectionLevel: 'L' });
        expect(ref.version).toBe(23);
        let diffs = 0;
        for (let i = 0; i < q23.modules.length; i++) {
          if (q23.modules[i] !== ref.modules.data[i]) diffs++;
        }
        expect(diffs).toBe(0);
      }

      // Representative multi-block versions V1, V7 (version bits), V16-M, V24-L, V40-L
      for (const [text, ec] of [
        ['HI', 'M'],
        ['B'.repeat(120), 'M'],
        ['C'.repeat(440), 'M'],
        ['d'.repeat(1100), 'L'],
        ['e'.repeat(2880), 'L'],
      ] as const) {
        const mat = api.encodeQrMatrix(text, ec);
        const r = rasterizeQrMatrix(mat, 3, 4, false);
        expect(api.decodeQrImageData(r.rgba, r.dim, r.dim)).toBe(text);
      }
    });
  });

  describe('7. End-to-End Two-Phone Air-Gap Bridge & HTML Security/Size Gates', () => {
    it('completes E2E ECDSA CS1/CSRES1 & WOTS+ shuffled CSRES1P air-gap bridge between SDK and HTML VM', async () => {
      const shares35 = splitSecretBytes32ToShares3of5(TEST_MASTER_SEED);
      const rebuiltSeedVm = api.combineSharesBytes32([shares35[4]!, shares35[0]!, shares35[2]!]);
      expect(rebuiltSeedVm.toLowerCase()).toBe(TEST_MASTER_SEED);

      // WOTS+ multi-frame CSRES1P round-trip with shuffled out-of-order QR scanning
      const w1 = deriveColdReserveWotsChild({ masterSeed: TEST_MASTER_SEED, vaultAddress: TEST_PQ_VAULT, index: 1 });
      const w9 = deriveColdReserveWotsChild({ masterSeed: TEST_MASTER_SEED, vaultAddress: TEST_PQ_VAULT, index: 9 });
      const pqReq = encodeAirgapRequestQr({
        mode: 'pq_spend',
        vault: 'pq_v1',
        vaultAddress: TEST_PQ_VAULT,
        slipId: 77n,
        asset: USDC_BASE_ADDRESS,
        slipAmount: 100_000_000n,
        payoutAmount: 40_000_000n,
        relayerFee: 1_000_000n,
        recipient: TEST_RECIPIENT,
        relayer: TEST_RELAYER,
        deadline: 0n,
        sourceIndexHint: 1,
        changeIndex: 9,
        expectedPqRoot: w1.pqRoot,
      });
      const vmSigned = api.signAirgapRequestOffline({ request: pqReq, masterSeed: rebuiltSeedVm });
      expect(vmSigned.format).toBe('CSRES1P');
      expect(vmSigned.frames.length).toBeGreaterThanOrEqual(4);
      expect(encodePaginatedAirgapFrames(vmSigned.qrText, 510)).toEqual(vmSigned.frames);
      for (const f of vmSigned.frames) {
        expect(f.startsWith(AIRGAP_RES_PAGE_PREFIX)).toBe(true);
        const parsed = parsePaginatedAirgapFrame(f);
        expect(parsed.total).toBe(vmSigned.frames.length);
        // Rasterize every single animated frame through QR encode -> jsQR decode
        const mat = api.encodeQrMatrix(f, 'auto');
        const rast = rasterizeQrMatrix(mat, 3, 4, false);
        expect(api.decodeQrImageData(rast.rgba, rast.dim, rast.dim)).toBe(f);
      }

      // Shuffle frames out of order and reconstruct via SDK
      const shuffled = [...vmSigned.frames].reverse();
      const assembled = assemblePaginatedAirgapFrames(shuffled);
      expect(assembled.startsWith(AIRGAP_RES_PREFIX)).toBe(true);
      const recon = await reconstructAirgapApprovalCall(shuffled, { expectedPqRoot: w1.pqRoot });
      expect(recon.format).toBe('CSRES1P');
      expect(recon.mode).toBe('pq_spend');
      expect(recon.to).toBe(TEST_PQ_VAULT);
      expect(recon.verifiedPqRoot).toBe(w1.pqRoot);
      expect(recon.changePqRoot).toBe(w9.pqRoot);
      expect(recon.changeIndex).toBe(9);
      expect(recon.relayer).toBe(TEST_RELAYER);

      const decodedPqCall = decodeFunctionData({
        abi: CRYPTO_SLIP_PQ_VAULT_V1_ABI,
        data: recon.calldata,
      });
      expect(decodedPqCall.functionName).toBe('spendWithWots');
      expect(decodedPqCall.args?.[0]).toMatchObject({
        slotId: 77n,
        recipient: TEST_RECIPIENT,
        payoutAmount: 40_000_000n,
        changePqRoot: w9.pqRoot,
        relayer: TEST_RELAYER,
        relayerFee: 1_000_000n,
        deadline: 0n,
      });

      // Direct EOA ECDSA cash request via CSREQ1 -> CSRES1 -> recoverAddress check
      const directAcct = privateKeyToAccount(TEST_ECDSA_KEY);
      expect(privateKeyToAddress(TEST_ECDSA_KEY)).toBe(directAcct.address);
      const directReq = api.encodeAirgapRequestQr({
        mode: 'v32_cash',
        vault: 'v32',
        slipId: 333n,
        asset: 'USDC',
        slipAmount: 25_000_000n,
        nonce: 5n,
        recipient: TEST_RECIPIENT,
        relayer: ZERO_ADDRESS,
        deadline: 1_960_000_000n,
        expectedClaimSigner: directAcct.address,
      });
      expect(directReq.startsWith(AIRGAP_REQ_PREFIX)).toBe(true);
      const vmCash = api.signAirgapRequestOffline({
        request: directReq,
        directPrivateKey: TEST_ECDSA_KEY,
        preferCs1ForCash: false,
      });
      const reconCash = await reconstructAirgapApprovalCall(vmCash.qrText, {
        slipNonce: 5n,
        expectedClaimSigner: directAcct.address,
      });
      expect(reconCash.recoveredClaimSigner).toBe(directAcct.address);
      const decodedRes = decodeAirgapResponseQr(vmCash.qrText);
      const recAddr = await recoverAddress({
        hash: reconCash.digest!,
        signature: decodedRes.sig65!,
      });
      expect(getAddress(recAddr)).toBe(directAcct.address);
    });

    it('enforces <266240 B size limit, LF-only, Apache-2.0 jsQR header, zero banned APIs, and 3-mirror SHA-256 sync', () => {
      const byteLen = Buffer.byteLength(html, 'utf8');
      expect(byteLen).toBeLessThan(266240);
      expect(html).not.toContain('\r');
      expect(html).toContain('jsQR (Apache-2.0, Copyright Cosmo Wolfe');
      expect(html).not.toMatch(/window\.ethereum|document\.cookie|eip6963|eth_requestAccounts|<script\s+src=|<link[^>]+href=["']https?:/i);

      const expectedHash = crypto.createHash('sha256').update(html, 'utf8').digest('hex');
      if (fs.existsSync(DEPLOY_ESCAPE_PATH)) {
        expect(fs.readFileSync(DEPLOY_ESCAPE_PATH, 'utf8')).toBe(html);
      }
      if (fs.existsSync(SDK_ESCAPE_PATH)) {
        expect(fs.readFileSync(SDK_ESCAPE_PATH, 'utf8')).toBe(html);
      }
      if (fs.existsSync(PUBLIC_ESCAPE_PATH)) {
        expect(fs.readFileSync(PUBLIC_ESCAPE_PATH, 'utf8')).toBe(html);
      }
      if (fs.existsSync(SHA256SUMS_PATH)) {
        const sums = fs.readFileSync(SHA256SUMS_PATH, 'utf8');
        expect(sums).toContain(`${expectedHash}  cryptoslip-escape.html`);
      }

      // Silence unused import lint warnings while validating exported helper shapes
      expect(V32_VAULT).toMatch(/^0x[0-9a-fA-F]{40}$/);
      expect(USDC_BASE_ADDRESS).toMatch(/^0x[0-9a-fA-F]{40}$/);
      expect(computePqSpendDigest({
        vaultAddress: TEST_PQ_VAULT,
        slotId: 1n,
        recipient: TEST_RECIPIENT,
        payoutAmount: 1n,
        changePqRoot: ZERO_BYTES32,
        relayer: ZERO_ADDRESS,
        relayerFee: 0n,
        deadline: 0n,
        chainId: BASE_CHAIN_ID,
      })).toMatch(/^0x[0-9a-fA-F]{64}$/);
      expect(verifyWotsSignature).toBeTypeOf('function');
    });
  });
});
