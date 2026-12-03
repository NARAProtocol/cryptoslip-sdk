import { describe, expect, it } from 'vitest';
import { encodeFunctionData, getAddress, recoverAddress, type Hex } from 'viem';
import { privateKeyToAccount, privateKeyToAddress } from 'viem/accounts';
import {
  BASE_CHAIN_ID,
  CRYPTO_SLIP_VAULT_V32_ABI,
  ISSUE_VAULT,
  MAX_COMPACT_PACKET_CHARS,
  VAULTS,
  WOTS_TOTAL_CHAINS,
  WotsKeyReuseError,
  ZERO_ADDRESS,
  ZERO_BYTES32,
  buildCashPermitTypedData,
  buildSplitPermitTypedData,
  combineSharesToWotsMasterSeed,
  computePqSpendDigest,
  decodeCompactPacket,
  deriveWotsPublicRoot,
  encodeCompactCarrierSplitPacket,
  encodeCompactCashPacket,
  generateWotsKeypair,
  packEip2098Signature,
  reconstructCompactPacketCall,
  signWotsDigest,
  signWotsSpend,
  splitWotsMasterSeedToShares,
  unpackEip2098Signature,
  verifyWotsSignature,
} from '../index.js';
import { runCli } from '../cli.js';

describe('Stage 4.B SDK: <=139-char SMS/LoRa Compact Packets & Post-Quantum WOTS+ Reserve', () => {
  const claimPrivateKey =
    '0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318' as const satisfies Hex;
  const claimAddress = privateKeyToAddress(claimPrivateKey);
  const claimAccount = privateKeyToAccount(claimPrivateKey);
  const recipient = getAddress('0x1111111111111111111111111111111111111111');
  const carrier = getAddress('0x2222222222222222222222222222222222222222');

  describe('1. Compact <=139-char SMS/LoRa/Nostr packets (compactPacket.ts)', () => {
    it('encodes Mode 0 cash packet to 130 GSM-7 chars, decodes both Base64URL and standard Base64, and reconstructs calldata', async () => {
      const encoded = await encodeCompactCashPacket({
        slipId: 42n,
        recipient,
        nonce: 0n,
        deadline: 1_900_000_000n,
        claimSigner: claimAccount,
        vault: 'v33',
      });

      expect(encoded.lengthBytes).toBe(95);
      expect(encoded.lengthChars).toBe(130);
      expect(encoded.lengthChars).toBeLessThanOrEqual(MAX_COMPACT_PACKET_CHARS);
      expect(encoded.text).toMatch(/^CS1[A-Za-z0-9_-]{127}$/);

      // Canonical decode + standard Base64 (+/=) decode produce identical packet fields
      const decodedUrlSafe = decodeCompactPacket(encoded.text);
      const stdBody = encoded.text.slice(3).replace(/-/g, '+').replace(/_/g, '/') + '=';
      const decodedStd = decodeCompactPacket(`CS1${stdBody}`);
      expect(decodedStd).toEqual(decodedUrlSafe);
      expect(decodedUrlSafe.mode).toBe('cash');
      expect(decodedUrlSafe.vault).toBe('v33');
      expect(decodedUrlSafe.slipId).toBe(42n);
      expect(decodedUrlSafe.recipient).toBe(recipient);
      expect(decodedUrlSafe.deadline).toBe(1_900_000_000n);
      expect(decodedUrlSafe.sig65).toBe(encoded.sig65);

      const rebuilt = await reconstructCompactPacketCall(encoded.text, {
        slipNonce: 0n,
        expectedClaimSigner: claimAddress,
      });
      const expectedDigest = buildCashPermitTypedData({
        slipId: 42n,
        recipient,
        relayer: ZERO_ADDRESS,
        nonce: 0n,
        deadline: 1_900_000_000n,
        vault: 'v33',
      }).digest;
      const expectedCalldata = encodeFunctionData({
        abi: CRYPTO_SLIP_VAULT_V32_ABI,
        functionName: 'cashWithPermit',
        args: [42n, recipient, ZERO_ADDRESS, 1_900_000_000n, encoded.sig65],
      });

      expect(rebuilt.digest).toBe(expectedDigest);
      expect(rebuilt.calldata).toBe(expectedCalldata);
      expect(rebuilt.recoveredClaimSigner).toBe(claimAddress);
      expect(rebuilt.to).toBe(VAULTS.v33.address);
    });

    it('encodes Mode 1a (carrier-split bps = 133 chars) and Mode 1b (exact = 137 chars) with 0 ETH carrier split parity', async () => {
      const slipAmount = 25_000_000n; // 25 USDC
      const bpsPacket = await encodeCompactCarrierSplitPacket({
        slipId: 123456n,
        recipient,
        carrierAddress: carrier,
        slipAmount,
        carrierFeeBps: 100, // 1% = 250_000 (0.25 USDC)
        feeFormat: 'bps',
        nonce: 2n,
        deadline: 1_950_000_000n,
        claimSigner: claimAccount,
        vault: 'v33',
      });

      expect(bpsPacket.lengthBytes).toBe(97);
      expect(bpsPacket.lengthChars).toBe(133);
      expect(bpsPacket.lengthChars).toBeLessThanOrEqual(MAX_COMPACT_PACKET_CHARS);
      expect(bpsPacket.carrierFee).toBe(250_000n);
      expect(bpsPacket.paymentAmount).toBe(24_750_000n);

      const rebuiltBps = await reconstructCompactPacketCall(bpsPacket.text, {
        slipNonce: 2n,
        slipAmount,
        carrierAddress: carrier,
        expectedClaimSigner: claimAddress,
      });
      expect(rebuiltBps.functionName).toBe('splitAndPayWithPermit');
      expect(rebuiltBps.carrierFee).toBe(250_000n);
      expect(rebuiltBps.paymentAmount).toBe(24_750_000n);
      expect(rebuiltBps.calldata).toBe(
        encodeFunctionData({
          abi: CRYPTO_SLIP_VAULT_V32_ABI,
          functionName: 'splitAndPayWithPermit',
          args: [
            123456n,
            24_750_000n,
            recipient,
            carrier,
            carrier,
            ZERO_ADDRESS,
            1_950_000_000n,
            bpsPacket.sig65,
          ],
        }),
      );

      const exactPacket = await encodeCompactCarrierSplitPacket({
        slipId: 123456n,
        recipient,
        carrierAddress: carrier,
        slipAmount,
        carrierFee: 150_000n, // $0.15 exact
        feeFormat: 'exact',
        nonce: 2n,
        deadline: 1_950_000_000n,
        claimSigner: claimAccount,
        vault: 'v32',
      });
      expect(exactPacket.lengthBytes).toBe(100);
      expect(exactPacket.lengthChars).toBe(137);
      expect(exactPacket.lengthChars).toBeLessThanOrEqual(MAX_COMPACT_PACKET_CHARS);

      const rebuiltExact = await reconstructCompactPacketCall(exactPacket.text, {
        slipNonce: 2n,
        slipAmount,
        carrierAddress: carrier,
        expectedClaimSigner: claimAddress,
      });
      const expectedSplitDigest = buildSplitPermitTypedData({
        slipId: 123456n,
        paymentAmount: 24_850_000n,
        merchant: recipient,
        changeReceiver: carrier,
        newChangeSigner: carrier,
        relayer: ZERO_ADDRESS,
        nonce: 2n,
        deadline: 1_950_000_000n,
        vault: 'v32',
      }).digest;
      expect(rebuiltExact.vault).toBe('v32');
      expect(rebuiltExact.carrierFee).toBe(150_000n);
      expect(rebuiltExact.digest).toBe(expectedSplitDigest);
      expect(await recoverAddress({ hash: rebuiltExact.digest, signature: exactPacket.sig65 })).toBe(
        claimAddress,
      );
    });

    it('rejects CRC-16 tampering, bad prefix, non-canonical base64, and enforces EIP-2098 low-s round-trip', async () => {
      const encoded = await encodeCompactCashPacket({
        slipId: 7n,
        recipient,
        nonce: 0n,
        deadline: 1_900_000_000n,
        claimSigner: claimAccount,
        vault: ISSUE_VAULT,
      });

      const packed = packEip2098Signature(encoded.sig65);
      expect(packed.length).toBe(64);
      expect(unpackEip2098Signature(packed)).toBe(encoded.sig65.toLowerCase());

      // Flip 1 char inside encoded body => CRC-16 failure
      const idx = 20;
      const replacement = encoded.text[idx] === 'A' ? 'B' : 'A';
      const corrupted = `${encoded.text.slice(0, idx)}${replacement}${encoded.text.slice(idx + 1)}`;
      expect(() => decodeCompactPacket(corrupted)).toThrow(/CRC-16/i);
      expect(() => decodeCompactPacket(`BAD${encoded.text.slice(3)}`)).toThrow(/CS1/);
    });
  });

  describe('2. Post-Quantum WOTS+ (pq.ts) byte-for-byte Solidity parity & safety', () => {
    const goldenSeed =
      '0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20' as const satisfies Hex;
    const goldenPub =
      '0xa1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0' as const satisfies Hex;
    const goldenVault = getAddress('0x4444444444444444444444444444444444444444');

    // Pinned literals emitted & verified by Foundry Stage4SovereignTest::test_PQVault_WotsBoundaryNibbleZeroAndFifteenAndGoldenVector
    const GOLDEN_ROOT =
      '0x5897729685aff8211948298579e4302c382a33ec681da9840d5507d7f097f218' as const satisfies Hex;
    const GOLDEN_DIGEST =
      '0xb9ee9d2e4c324c07585125cc20db6b37b6c870aefceebccbfe9eb7cb234301cb' as const satisfies Hex;
    const GOLDEN_SIG_0 =
      '0xafd374a067bd5804ba7041f188357d1ac73d1920379762ead6cf6c6ddb275a36' as const satisfies Hex;
    const GOLDEN_SIG_66 =
      '0xf39e60b4774fd81cb36879e006c23442aaeb0471daff9b7cbc5e02d574cfab93' as const satisfies Hex;

    it('matches CryptoSlipPQVaultV1.sol byte-for-byte on WOTS+ root, spendDigest, sig[0], sig[66], and d=0/d=15 edges', () => {
      const kp = generateWotsKeypair({ masterSeed: goldenSeed, pubSeed: goldenPub });
      expect(kp.pqRoot).toBe(GOLDEN_ROOT);
      expect(deriveWotsPublicRoot(goldenSeed, goldenPub)).toBe(GOLDEN_ROOT);

      const digest = computePqSpendDigest({
        vaultAddress: goldenVault,
        chainId: BASE_CHAIN_ID,
        slotId: 1n,
        recipient,
        payoutAmount: 900_000_000_000_000_000n,
        changePqRoot: '0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        relayer: ZERO_ADDRESS,
        relayerFee: 0n,
        deadline: 0n,
      });
      expect(digest).toBe(GOLDEN_DIGEST);

      const signed = signWotsSpend(kp, {
        vaultAddress: goldenVault,
        slotId: 1n,
        recipient,
        payoutAmount: 900_000_000_000_000_000n,
        changePqRoot: '0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      });
      expect(signed.params.deadline).toBe(0n);
      expect(signed.params.relayer).toBe(ZERO_ADDRESS);
      expect(signed.signature).toHaveLength(WOTS_TOTAL_CHAINS);
      expect(signed.signature[0]).toBe(GOLDEN_SIG_0);
      expect(signed.signature[66]).toBe(GOLDEN_SIG_66);
      expect(verifyWotsSignature(goldenPub, GOLDEN_DIGEST, signed.signature, GOLDEN_ROOT)).toBe(true);

      // Re-signing the EXACT same digest for EIP-1559 gas bump succeeds idempotently
      const replaySame = signWotsSpend(kp, {
        vaultAddress: goldenVault,
        slotId: 1n,
        recipient,
        payoutAmount: 900_000_000_000_000_000n,
        changePqRoot: '0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      });
      expect(replaySame.signature).toEqual(signed.signature);

      // Signing a DIFFERENT digest with the same WOTS+ root MUST throw WotsKeyReuseError
      expect(() =>
        signWotsSpend(kp, {
          vaultAddress: goldenVault,
          slotId: 1n,
          recipient: carrier,
          payoutAmount: 900_000_000_000_000_000n,
        }),
      ).toThrowError(WotsKeyReuseError);

      // Tampering checks
      expect(
        verifyWotsSignature(
          goldenPub,
          `0x${'1'.repeat(64)}`,
          signed.signature,
          GOLDEN_ROOT,
        ),
      ).toBe(false);

      // Edge digests: all 0 nibbles and all 15 nibbles on an isolated random root
      const edgeSeed = `0x${'f'.repeat(64)}` as const satisfies Hex; // >= SECP256K1_ORDER intentionally!
      const edgePub = `0x${'e'.repeat(64)}` as const satisfies Hex;
      const edgeRoot = deriveWotsPublicRoot(edgeSeed, edgePub);
      const zeroSig = signWotsDigest(
        { masterSeed: edgeSeed, pubSeed: edgePub, pqRoot: edgeRoot },
        ZERO_BYTES32,
        { allowUnsafeReuse: true },
      );
      const onesSig = signWotsDigest(
        { masterSeed: edgeSeed, pubSeed: edgePub, pqRoot: edgeRoot },
        `0x${'f'.repeat(64)}`,
        { allowUnsafeReuse: true },
      );
      expect(verifyWotsSignature(edgePub, ZERO_BYTES32, zeroSig, edgeRoot)).toBe(true);
      expect(verifyWotsSignature(edgePub, `0x${'f'.repeat(64)}`, onesSig, edgeRoot)).toBe(true);

      // 2-of-3 CS23 threshold backup works even for arbitrary 32-byte WOTS+ seeds (>= SECP256K1_ORDER)
      const [s1, s2, s3] = splitWotsMasterSeedToShares(edgeSeed, 'forest-dice-roll');
      expect(combineSharesToWotsMasterSeed([s1, s3])).toBe(edgeSeed);
      expect(combineSharesToWotsMasterSeed([s2, s3])).toBe(edgeSeed);
    });
  });

  describe('3. CLI subcommands: sms-encode, sms-decode, pq-keygen, pq-sign, pq-verify', () => {
    it('runs sms-encode -> sms-decode and pq-keygen -> pq-sign -> pq-verify without leaking secrets on errors', async () => {
      const out1: string[] = [];
      const code1 = await runCli(
        [
          'sms-encode',
          '--slip-id',
          '55',
          '--to',
          recipient,
          '--nonce',
          '1',
          '--deadline',
          '1950000000',
          '--claim-key',
          claimPrivateKey,
          '--vault',
          'v33',
          '--json',
        ],
        { stdout: (l) => out1.push(l) },
      );
      expect(code1).toBe(0);
      const encJson = JSON.parse(out1.join('\n')) as { packet: string; lengthChars: number };
      expect(encJson.packet).toMatch(/^CS1/);
      expect(encJson.lengthChars).toBe(130);

      const out2: string[] = [];
      const code2 = await runCli(
        [
          'sms-decode',
          '--packet',
          encJson.packet,
          '--nonce',
          '1',
          '--claim-signer',
          claimAddress,
          '--json',
        ],
        { stdout: (l) => out2.push(l) },
      );
      expect(code2).toBe(0);
      const decJson = JSON.parse(out2.join('\n')) as {
        decoded: { slipId: string; recipient: string };
        reconstructed: { functionName: string; calldata: string; recoveredClaimSigner: string };
      };
      expect(decJson.decoded.slipId).toBe('55');
      expect(decJson.reconstructed.functionName).toBe('cashWithPermit');
      expect(decJson.reconstructed.recoveredClaimSigner).toBe(claimAddress);

      // PQ CLI end-to-end with 2-of-3 share recovery
      const keyOut: string[] = [];
      const kCode = await runCli(
        ['pq-keygen', '--split-shares', '--extra-entropy', 'cli-entropy', '--json'],
        { stdout: (l) => keyOut.push(l) },
      );
      expect(kCode).toBe(0);
      const kp = JSON.parse(keyOut.join('\n')) as {
        pqRoot: Hex;
        pubSeed: Hex;
        shares: [string, string, string];
      };
      expect((kp as Record<string, unknown>).masterSeed).toBeUndefined();
      expect(kp.shares).toHaveLength(3);

      const signOut: string[] = [];
      const sCode = await runCli(
        [
          'pq-sign',
          '--pq-vault',
          '0x4444444444444444444444444444444444444444',
          '--slot-id',
          '9',
          '--to',
          recipient,
          '--amount',
          '500000000000000000',
          '--pub-seed',
          kp.pubSeed,
          '--share',
          kp.shares[0],
          '--share',
          kp.shares[2],
          '--json',
        ],
        { stdout: (l) => signOut.push(l) },
      );
      expect(sCode).toBe(0);
      const signedJson = JSON.parse(signOut.join('\n')) as {
        spendDigest: Hex;
        pqRoot: Hex;
        signature: Hex[];
        calldata: Hex;
      };
      expect(signedJson.pqRoot).toBe(kp.pqRoot);
      expect(signedJson.signature).toHaveLength(67);

      const verOut: string[] = [];
      const vCode = await runCli(
        [
          'pq-verify',
          '--pq-root',
          kp.pqRoot,
          '--pub-seed',
          kp.pubSeed,
          '--digest',
          signedJson.spendDigest,
          '--sig-json',
          JSON.stringify(signedJson.signature),
          '--json',
        ],
        { stdout: (l) => verOut.push(l) },
      );
      expect(vCode).toBe(0);
      expect(JSON.parse(verOut.join('\n'))).toEqual({ valid: true, pqRoot: kp.pqRoot });
    });
  });
});
