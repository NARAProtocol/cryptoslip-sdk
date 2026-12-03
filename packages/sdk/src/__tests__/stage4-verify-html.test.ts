import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runInNewContext } from 'node:vm';
import {
  encodeAbiParameters,
  getAddress,
  hashTypedData,
  keccak256,
  parseAbiParameters,
  stringToHex,
  type Address,
  type Hex,
} from 'viem';
import { privateKeyToAccount, privateKeyToAddress } from 'viem/accounts';
import { describe, expect, it } from 'vitest';
import {
  encodeCompactCarrierSplitPacket,
  encodeCompactCashPacket,
  reconstructCompactPacketCall,
} from '../compactPacket.js';
import { BASE_CHAIN_ID, ZERO_ADDRESS } from '../constants.js';
import {
  combineSharesToWotsMasterSeed,
  signWotsSpend,
  splitWotsMasterSeedToShares,
} from '../pq.js';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../..');
const DEPLOY_VERIFY_HTML = path.join(REPO_ROOT, 'deploy/offline/cryptoslip-verify.html');
const SDK_VERIFY_HTML = path.join(REPO_ROOT, 'packages/sdk/escape/cryptoslip-verify.html');
const CLIENT_VERIFY_HTML = path.join(REPO_ROOT, 'client/public/cryptoslip-verify.html');
const VERIFY_SHA_FILE = path.join(REPO_ROOT, 'deploy/offline/SHA256SUMS.txt');

const DEPLOY_ESCAPE_HTML = path.join(REPO_ROOT, 'deploy/escape/cryptoslip-escape.html');
const SDK_ESCAPE_HTML = path.join(REPO_ROOT, 'packages/sdk/escape/cryptoslip-escape.html');
const ACTIVE_VERIFY_HTML = existsSync(DEPLOY_VERIFY_HTML) ? DEPLOY_VERIFY_HTML : SDK_VERIFY_HTML;
const ACTIVE_ESCAPE_HTML = existsSync(DEPLOY_ESCAPE_HTML) ? DEPLOY_ESCAPE_HTML : SDK_ESCAPE_HTML;
const SECP_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

interface VerifyCheckItem {
  label: string;
  ok: boolean;
  detail: string;
}

interface VerifyResult {
  ok: boolean;
  digest: string;
  slotKey?: string;
  checks: VerifyCheckItem[];
}

interface VerifyVmApi {
  keccak256Hex: (input: string | Uint8Array) => Hex;
  validateAddressStrict: (a: string) => Address;
  ecrecover: (digest: Hex | Uint8Array, sig: string) => Address;
  domainSeparator: (bondContract: string, chainId?: number) => Hex;
  hashChequePromise: (
    promise: Record<string, unknown>,
    bondContract: string,
    chainId?: number,
  ) => Hex;
  encodeGetMerchantSnapshotCall: (merchant: string, asset: string) => Hex;
  encodeSlotsCall: (merchant: string, slotId: bigint | number | string) => Hex;
  decodeMerchantSnapshotResult: (hex: Hex) => {
    activeBond: string;
    unbonding: string;
    unbondReadyAt: number;
    activeEpochId: string;
  };
  decodeSlotResult: (hex: Hex) => {
    asset: Address;
    fundedAmount: string;
    cancelableAfter: number;
    closedAt: number;
    status: number;
    redeemedDigest: Hex;
  };
  verifyPromiseOffline: (
    promise: string | Record<string, unknown>,
    snapshot: Record<string, unknown> | null,
    opts?: {
      myAddress?: string;
      nowSec?: number;
      seenSlots?: Record<string, string>;
    },
  ) => VerifyResult;
  acceptPromiseOffline: (
    promise: string | Record<string, unknown>,
    snapshot: Record<string, unknown> | null,
    opts?: {
      myAddress?: string;
      nowSec?: number;
      seenSlots?: Record<string, string>;
    },
  ) => { ok: boolean; res: VerifyResult; seenSlots: Record<string, string> };
}

interface EscapeStage4VmApi {
  encodeCompactCashPacket: (inp: Record<string, unknown>) => {
    text: string;
    digest: Hex;
    sig65: Hex;
    sig2098: Hex;
    lengthChars: number;
    lengthBytes: number;
  };
  encodeCompactCarrierSplitPacket: (inp: Record<string, unknown>) => {
    text: string;
    digest: Hex;
    sig65: Hex;
    sig2098: Hex;
    lengthChars: number;
    lengthBytes: number;
  };
  decodeCompactPacket: (raw: string) => Record<string, unknown>;
  reconstructCompactPacketCall: (
    pkt: string | Record<string, unknown>,
    ctx: Record<string, unknown>,
  ) => {
    to: Address;
    calldata: Hex;
    digest: Hex;
    sig65: Hex;
    recoveredClaimSigner: Address;
  };
  generateWotsKeypair: (opts?: Record<string, unknown>) => {
    scheme: string;
    masterSeed: Hex;
    pubSeed: Hex;
    pqRoot: Hex;
  };
  deriveWotsPublicRoot: (ms: string, ps: string) => Hex;
  splitBytes32Shares2of3: (hex32: string) => [string, string, string];
  combineSharesBytes32: (shares: string | string[]) => Hex;
  signWotsDigest: (
    kp: { masterSeed: string; pubSeed: string; pqRoot?: string },
    digest: string,
  ) => Hex[];
  verifyWotsSignature: (
    ps: string,
    digest: string,
    sig: readonly string[],
    expectedRoot: string,
  ) => boolean;
  signWotsSpend: (
    kp: { masterSeed: string; pubSeed: string; pqRoot?: string },
    params: Record<string, unknown>,
  ) => {
    spendDigest: Hex;
    pqRoot: Hex;
    pubSeed: Hex;
    signature: Hex[];
    calldata: Hex;
    to: Address;
    chainId: number;
  };
}

function loadVmScript<T>(filePath: string, globalKey: string): T {
  const html = readFileSync(filePath, 'utf8');
  const m = /<script>([\s\S]*?)<\/script>/.exec(html);
  if (!m?.[1]) {
    throw new Error(`Could not find inline <script> inside ${filePath}`);
  }
  const sandbox: Record<string, unknown> = {
    TextEncoder,
    TextDecoder,
    Uint8Array,
    Uint32Array,
    DataView,
    Array,
    Math,
    BigInt,
    Number,
    String,
    RegExp,
    Error,
    Object,
    JSON,
    Date,
    URLSearchParams,
    atob: (b64: string) => Buffer.from(b64, 'base64').toString('binary'),
    crypto: globalThis.crypto,
    globalThis: {},
  };
  sandbox.globalThis = sandbox;
  runInNewContext(m[1], sandbox);
  const api = sandbox[globalKey] as T | undefined;
  if (!api) {
    throw new Error(`Inline script did not expose ${globalKey}`);
  }
  return api;
}

function detKey(label: string): Hex {
  return keccak256(stringToHex(`stage4c-vm-test:${label}`));
}

const CHEQUE_PROMISE_TYPES = {
  ChequePromise: [
    { name: 'merchant', type: 'address' },
    { name: 'slotId', type: 'uint256' },
    { name: 'payee', type: 'address' },
    { name: 'asset', type: 'address' },
    { name: 'amount', type: 'uint256' },
    { name: 'issuedAt', type: 'uint48' },
    { name: 'validUntil', type: 'uint48' },
    { name: 'promiseNonce', type: 'uint64' },
  ],
} as const;

describe('Stage 4.C Standalone <15 KB Verifier & Escape Extensions VM Parity', () => {
  it('cryptoslip-verify.html is strictly < 15,360 B, LF-only, zero-CDN, matches mirrors & SHA256SUMS.txt', () => {
    const sdkRaw = readFileSync(SDK_VERIFY_HTML);
    const canonicalRaw = existsSync(DEPLOY_VERIFY_HTML) ? readFileSync(DEPLOY_VERIFY_HTML) : sdkRaw;

    expect(sdkRaw.length).toBeLessThan(15360);
    expect(sdkRaw.equals(canonicalRaw)).toBe(true);
    if (existsSync(CLIENT_VERIFY_HTML)) {
      expect(readFileSync(CLIENT_VERIFY_HTML).equals(canonicalRaw)).toBe(true);
    }

    const html = sdkRaw.toString('utf8');
    expect(html).not.toContain('\r\n');
    if (existsSync(VERIFY_SHA_FILE)) {
      const sums = readFileSync(VERIFY_SHA_FILE, 'utf8');
      const sha = createHash('sha256').update(canonicalRaw).digest('hex');
      expect(sums.trim()).toBe(`${sha}  cryptoslip-verify.html`);
    }

    expect(html).not.toMatch(/<script[^>]+src=/i);
    expect(html).not.toMatch(/<link[^>]+rel=["']stylesheet/i);
    for (const bad of ['window.ethereum', 'eip6963', 'eth_requestAccounts', 'eth_sendTransaction', 'document.cookie']) {
      expect(html).not.toContain(bad);
    }
  });

  it('cryptoslip-verify.html VM crypto matches viem keccak256, EIP-712 ChequePromise, ecrecover & enforces low-s', async () => {
    const api = loadVmScript<VerifyVmApi>(ACTIVE_VERIFY_HTML, '__CRYPTOSLIP_VERIFY__');

    for (const s of ['', 'hello', 'A'.repeat(136), 'CryptoSLIP-UTF8-čęėįšųū-'.repeat(8)]) {
      expect(api.keccak256Hex(s)).toBe(keccak256(stringToHex(s)));
    }
    expect(api.keccak256Hex('0xdeadbeef01020304')).toBe(keccak256('0xdeadbeef01020304'));

    const bondContract = '0x5555555555555555555555555555555555555555' as Address;
    const asset = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913' as Address;
    const payee = privateKeyToAddress(detKey('seller-payee'));

    for (const idx of [1, 2, 3, 4]) {
      const mKey = detKey(`merchant-${idx}`);
      const account = privateKeyToAccount(mKey);
      const promise = {
        merchant: account.address,
        slotId: BigInt(idx * 10),
        payee,
        asset,
        amount: 25_000_000n,
        issuedAt: 1_700_000_000,
        validUntil: 1_700_600_000,
        promiseNonce: BigInt(idx),
      };
      const typedArgs = {
        domain: {
          name: 'CryptoSlip Merchant Bond',
          version: '1',
          chainId: BASE_CHAIN_ID,
          verifyingContract: bondContract,
        },
        types: CHEQUE_PROMISE_TYPES,
        primaryType: 'ChequePromise',
        message: promise,
      } as const;

      const viemDigest = hashTypedData(typedArgs);
      const sig = await account.signTypedData(typedArgs);
      const htmlDigest = api.hashChequePromise(
        {
          merchant: promise.merchant,
          slotId: promise.slotId.toString(),
          payee: promise.payee,
          asset: promise.asset,
          amount: promise.amount.toString(),
          issuedAt: promise.issuedAt,
          validUntil: promise.validUntil,
          promiseNonce: promise.promiseNonce.toString(),
        },
        bondContract,
        BASE_CHAIN_ID,
      );
      expect(htmlDigest).toBe(viemDigest);
      expect(api.ecrecover(htmlDigest, sig)).toBe(account.address);

      // Malleable high-s signature MUST be rejected
      const rHex = sig.slice(2, 66);
      const sBig = BigInt(`0x${sig.slice(66, 130)}`);
      const vByte = Number.parseInt(sig.slice(130, 132), 16);
      const highS = (SECP_N - sBig).toString(16).padStart(64, '0');
      const flippedV = (vByte === 27 ? 28 : 27).toString(16).padStart(2, '0');
      const malleatedSig = `0x${rHex}${highS}${flippedV}`;
      expect(() => api.ecrecover(htmlDigest, malleatedSig)).toThrow();
    }

    // ABI call encoders + decoders parity
    const snapCall = api.encodeGetMerchantSnapshotCall(payee, asset);
    expect(snapCall.startsWith('0x')).toBe(true);
    expect(snapCall.length).toBe(10 + 128);
    const decodedSnap = api.decodeMerchantSnapshotResult(
      encodeAbiParameters(parseAbiParameters('uint256, uint256, uint48, uint64'), [
        500_000_000n,
        0n,
        0,
        0n,
      ]),
    );
    expect(decodedSnap).toEqual({
      activeBond: '500000000',
      unbonding: '0',
      unbondReadyAt: 0,
      activeEpochId: '0',
    });

    const redeemed = detKey('redeemed-sample');
    const decodedSlot = api.decodeSlotResult(
      encodeAbiParameters(parseAbiParameters('address, uint256, uint48, uint48, uint8, bytes32'), [
        asset,
        25_000_000n,
        1_700_259_200,
        0,
        1,
        redeemed,
      ]),
    );
    expect(decodedSlot.asset).toBe(getAddress(asset));
    expect(decodedSlot.fundedAmount).toBe('25000000');
    expect(decodedSlot.status).toBe(1);
    expect(decodedSlot.redeemedDigest).toBe(redeemed);
  });

  it('cryptoslip-verify.html enforces all 5 offline forest checks (GREEN/RED + device slot replay)', async () => {
    const api = loadVmScript<VerifyVmApi>(ACTIVE_VERIFY_HTML, '__CRYPTOSLIP_VERIFY__');
    const bondContract = '0x5555555555555555555555555555555555555555' as Address;
    const asset = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913' as Address;
    const merchantAcct = privateKeyToAccount(detKey('merchant-forest'));
    const sellerAddr = privateKeyToAddress(detKey('seller-forest'));
    const otherAddr = privateKeyToAddress(detKey('other-forest'));
    const nowSec = 1_750_000_000;

    const msg = {
      merchant: merchantAcct.address,
      slotId: 7n,
      payee: sellerAddr,
      asset,
      amount: 10_000_000n,
      issuedAt: nowSec - 600,
      validUntil: nowSec + 86_400,
      promiseNonce: 1n,
    };
    const sig = await merchantAcct.signTypedData({
      domain: {
        name: 'CryptoSlip Merchant Bond',
        version: '1',
        chainId: BASE_CHAIN_ID,
        verifyingContract: bondContract,
      },
      types: CHEQUE_PROMISE_TYPES,
      primaryType: 'ChequePromise',
      message: msg,
    });
    const basePromise = {
      ...msg,
      slotId: '7',
      amount: '10000000',
      promiseNonce: '1',
      signature: sig,
    };
    const merchantKey = merchantAcct.address.toLowerCase();
    const assetKey = asset.toLowerCase();
    const baseSnap = {
      bondContract,
      chainId: BASE_CHAIN_ID,
      fetchedAt: nowSec - 3600,
      merchants: {
        [merchantKey]: {
          [assetKey]: {
            activeBond: '50000000',
            unbonding: '0',
            unbondReadyAt: 0,
            activeEpochId: '0',
          },
        },
      },
      slots: {
        [`${merchantKey}:7`]: {
          asset,
          fundedAmount: '10000000',
          cancelableAfter: nowSec + 259200,
          closedAt: 0,
          status: 1,
        },
      },
    };

    // Valid -> GREEN & acceptPromiseOffline caches slot replay
    const accepted = api.acceptPromiseOffline(basePromise, baseSnap, {
      myAddress: sellerAddr,
      nowSec,
      seenSlots: {},
    });
    expect(accepted.ok).toBe(true);
    expect(accepted.res.checks.every((c) => c.ok)).toBe(true);

    // Check 5 replay on same device -> RED
    const replay = api.verifyPromiseOffline(basePromise, baseSnap, {
      myAddress: sellerAddr,
      nowSec,
      seenSlots: accepted.seenSlots,
    });
    expect(replay.ok).toBe(false);
    expect(replay.checks[4]?.ok).toBe(false);

    // Check 1 fail (wrong amount signed / bad sig) -> RED
    const badSig = api.verifyPromiseOffline(
      { ...basePromise, amount: '10000001' },
      baseSnap,
      { myAddress: sellerAddr, nowSec },
    );
    expect(badSig.ok).toBe(false);
    expect(badSig.checks[0]?.ok).toBe(false);

    // Check 2 fail (wrong payee or broken EIP-55 checksum) -> RED
    const wrongPayee = api.verifyPromiseOffline(basePromise, baseSnap, {
      myAddress: otherAddr,
      nowSec,
    });
    expect(wrongPayee.ok).toBe(false);
    expect(wrongPayee.checks[1]?.ok).toBe(false);

    // Check 3 fail (stale snapshot > 7 days = 604800s) -> RED
    const staleSnap = api.verifyPromiseOffline(
      basePromise,
      { ...baseSnap, fetchedAt: nowSec - 604801 },
      { myAddress: sellerAddr, nowSec },
    );
    expect(staleSnap.ok).toBe(false);
    expect(staleSnap.checks[2]?.ok).toBe(false);

    // Check 4 fail (unbonding > 0 or activeEpochId > 0) -> RED
    const unbondingSnap = api.verifyPromiseOffline(
      basePromise,
      {
        ...baseSnap,
        merchants: {
          [merchantKey]: {
            [assetKey]: {
              activeBond: '50000000',
              unbonding: '1',
              unbondReadyAt: nowSec + 1209600,
              activeEpochId: '0',
            },
          },
        },
      },
      { myAddress: sellerAddr, nowSec },
    );
    expect(unbondingSnap.ok).toBe(false);
    expect(unbondingSnap.checks[3]?.ok).toBe(false);

    const slashedSnap = api.verifyPromiseOffline(
      basePromise,
      {
        ...baseSnap,
        merchants: {
          [merchantKey]: {
            [assetKey]: {
              activeBond: '50000000',
              unbonding: '0',
              unbondReadyAt: 0,
              activeEpochId: '2',
            },
          },
        },
      },
      { myAddress: sellerAddr, nowSec },
    );
    expect(slashedSnap.ok).toBe(false);
    expect(slashedSnap.checks[3]?.ok).toBe(false);

    // Check 5 fail (underfunded or closed slot) -> RED
    const underfundedSnap = api.verifyPromiseOffline(
      basePromise,
      {
        ...baseSnap,
        slots: {
          [`${merchantKey}:7`]: {
            asset,
            fundedAmount: '9999999',
            status: 1,
          },
        },
      },
      { myAddress: sellerAddr, nowSec },
    );
    expect(underfundedSnap.ok).toBe(false);
    expect(underfundedSnap.checks[4]?.ok).toBe(false);
  });

  it('cryptoslip-escape.html VM CS1 SMS/LoRa & WOTS+ golden vector match SDK/Solidity byte-for-byte with one-time guard', async () => {
    const api = loadVmScript<EscapeStage4VmApi>(ACTIVE_ESCAPE_HTML, '__CRYPTOSLIP_ESCAPE__');
    const claimKey = detKey('cs1-claim-key');
    const claimSigner = privateKeyToAccount(claimKey);
    const recipient = privateKeyToAddress(detKey('cs1-rcpt'));
    const carrier = privateKeyToAddress(detKey('cs1-car'));
    const deadline = 1_900_000_000n;

    // Mode 0 (130 chars)
    const sdkCash = await encodeCompactCashPacket({
      slipId: 42n,
      recipient,
      nonce: 2n,
      deadline,
      claimSigner,
      vault: 'v33',
    });
    const htmlCash = api.encodeCompactCashPacket({
      slipId: '42',
      recipient,
      nonce: '2',
      deadline: deadline.toString(),
      claimKey,
      vault: 'v33',
    });
    expect(htmlCash.lengthChars).toBe(130);
    expect(htmlCash.text).toBe(sdkCash.text);
    expect(htmlCash.sig65).toBe(sdkCash.sig65);

    const stdBase64 = `CS1${Buffer.from(sdkCash.bytes).toString('base64')}`;
    const decFromStd = api.decodeCompactPacket(stdBase64);
    expect(decFromStd.slipId).toBe(42n);

    const recSdkCash = await reconstructCompactPacketCall(htmlCash.text, {
      slipNonce: 2n,
      expectedClaimSigner: claimSigner.address,
    });
    const recHtmlCash = api.reconstructCompactPacketCall(htmlCash.text, {
      slipNonce: '2',
      expectedClaimSigner: claimSigner.address,
    });
    expect(recHtmlCash.calldata).toBe(recSdkCash.calldata);
    expect(recHtmlCash.digest).toBe(recSdkCash.digest);

    // Mode 1a bps (133 chars) + Mode 1b exact (137 chars)
    const sdkBps = await encodeCompactCarrierSplitPacket({
      slipId: 77n,
      recipient,
      carrierAddress: carrier,
      slipAmount: 10_000_000n,
      carrierFeeBps: 150,
      nonce: 1n,
      deadline,
      claimSigner,
    });
    const htmlBps = api.encodeCompactCarrierSplitPacket({
      slipId: '77',
      recipient,
      carrierAddress: carrier,
      slipAmount: '10000000',
      feeFormat: 'bps',
      carrierFeeBps: 150,
      nonce: '1',
      deadline: deadline.toString(),
      claimKey,
    });
    expect(htmlBps.lengthChars).toBe(133);
    expect(htmlBps.text).toBe(sdkBps.text);

    const sdkExact = await encodeCompactCarrierSplitPacket({
      slipId: 78n,
      recipient,
      carrierAddress: carrier,
      slipAmount: 10_000_000n,
      carrierFee: 100_000n,
      nonce: 3n,
      deadline,
      claimSigner,
    });
    const htmlExact = api.encodeCompactCarrierSplitPacket({
      slipId: '78',
      recipient,
      carrierAddress: carrier,
      slipAmount: '10000000',
      feeFormat: 'exact',
      carrierFee: '100000',
      nonce: '3',
      deadline: deadline.toString(),
      claimKey,
    });
    expect(htmlExact.lengthChars).toBe(137);
    expect(htmlExact.text).toBe(sdkExact.text);

    // Pinned Solidity CryptoSlipPQVaultV1 golden vector
    const masterSeed = '0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20' as Hex;
    const pubSeed = '0xa1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0' as Hex;
    const changePqRoot = '0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' as Hex;
    const pqVault = '0x4444444444444444444444444444444444444444' as Address;
    const pqRecipient = '0x1111111111111111111111111111111111111111' as Address;

    const htmlRoot = api.deriveWotsPublicRoot(masterSeed, pubSeed);
    expect(htmlRoot).toBe('0x5897729685aff8211948298579e4302c382a33ec681da9840d5507d7f097f218');

    const htmlSpent = api.signWotsSpend(
      { masterSeed, pubSeed },
      {
        vaultAddress: pqVault,
        chainId: BASE_CHAIN_ID,
        slotId: 1,
        recipient: pqRecipient,
        payoutAmount: '900000000000000000',
        changePqRoot,
        relayer: ZERO_ADDRESS,
        relayerFee: 0,
        deadline: 0,
      },
    );
    const sdkSpent = signWotsSpend(
      { masterSeed, pubSeed },
      {
        vaultAddress: pqVault,
        chainId: BASE_CHAIN_ID,
        slotId: 1n,
        recipient: pqRecipient,
        payoutAmount: 900_000_000_000_000_000n,
        changePqRoot,
      },
    );
    expect(htmlSpent.spendDigest).toBe(
      '0xb9ee9d2e4c324c07585125cc20db6b37b6c870aefceebccbfe9eb7cb234301cb',
    );
    expect(htmlSpent.signature[0]).toBe(
      '0xafd374a067bd5804ba7041f188357d1ac73d1920379762ead6cf6c6ddb275a36',
    );
    expect(htmlSpent.signature[66]).toBe(
      '0xf39e60b4774fd81cb36879e006c23442aaeb0471daff9b7cbc5e02d574cfab93',
    );
    expect(htmlSpent.calldata).toBe(sdkSpent.calldata);

    // One-time WOTS+ signing guard: idempotent same digest, throws on second distinct digest
    const idempotent = api.signWotsDigest({ masterSeed, pubSeed, pqRoot: htmlRoot }, htmlSpent.spendDigest);
    expect(idempotent[0]).toBe(htmlSpent.signature[0]);
    expect(() =>
      api.signWotsDigest(
        { masterSeed, pubSeed, pqRoot: htmlRoot },
        keccak256(stringToHex('second-different-message')),
      ),
    ).toThrow(/one-time/i);

    // Arbitrary 32B (> secp256k1 N) CS23 shares interop between HTML VM and SDK
    const highSeed = '0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff' as Hex;
    const htmlShares = api.splitBytes32Shares2of3(highSeed);
    expect(combineSharesToWotsMasterSeed([htmlShares[0], htmlShares[2]])).toBe(highSeed);
    const sdkShares = splitWotsMasterSeedToShares(highSeed);
    expect(api.combineSharesBytes32([sdkShares[1], sdkShares[2]])).toBe(highSeed);
  });
});
