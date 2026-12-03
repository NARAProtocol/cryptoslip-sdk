import {
  AbiCoder,
  Wallet,
  computeAddress,
  computeHmac,
  getBytes,
  keccak256 as ethersKeccak256,
  scrypt,
  toUtf8Bytes,
} from 'ethers';
import {
  createWalletClient,
  decodeFunctionData,
  http,
  keccak256,
  parseAbi,
  recoverTypedDataAddress,
  stringToHex,
  type Address,
  type Hex,
  type PublicClient,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { base } from 'viem/chains';
import { describe, expect, it } from 'vitest';
import { CRYPTO_SLIP_VAULT_V32_ABI, SIMPLE_7702_ACCOUNT_ABI } from '../abi.js';
import {
  BASE_CHAIN_ID,
  CANONICAL_VAULT_V32_ADDRESS,
  CANONICAL_VAULT_V33_ADDRESS,
  MIN_CIRCLE_PAYMASTER_USDC_UNITS,
  USDC_BASE_ADDRESS,
  ZERO_ADDRESS,
  vaultAddress,
  type VaultTag,
} from '../constants.js';
import { containsClaimKey, redactClaimSecretText } from '../link.js';
import { keepSlip, refundSlipDirect } from '../operations.js';
import {
  ACCEPT_PERMIT_V32_TYPES,
  MIN_LINK_KEEP_PASSPHRASE_LENGTH,
  REFERRAL_CONSENT_V32_TYPES,
  deriveLinkPassphraseKeptKey,
  getVaultDomain,
} from '../permits.js';

const ERC20_TRANSFER_TEST_ABI = parseAbi(['function transfer(address to, uint256 value) returns (bool)']);
import { CANONICAL_SIMPLE_7702_DELEGATION_CODE, RelayGatewayClient, type UserOpCall } from '../paymaster.js';
import { BoundedAgentPolicy, PolicyViolationError, redactSecretsFromToolOutput } from '../policy.js';

// Runtime-derived test keys (no literal 64-hex private key constants in source)
const deriveTestKey = (seed: string): Hex => keccak256(stringToHex(seed));

const SECP256K1_ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const LINK_SALTED_KEEP_PURPOSE = 'CryptoSLIP/link-salted-keep/v1';

/**
 * Exact client reference copied from `client/src/lib/keptSlipRecovery.ts:761-828`
 * (`deriveLinkPassphraseKeptKey`) to guarantee byte-for-byte cross-runtime KDF parity.
 */
async function clientReferenceDeriveLinkPassphraseKeptKey(params: {
  linkClaimKey: string;
  passphrase: string;
  vault: VaultTag;
  slipId: string;
  forbiddenAddresses?: Iterable<string>;
}): Promise<string> {
  const vaultAddr = vaultAddress(params.vault);
  const id = BigInt(params.slipId);
  const rawLinkPk = params.linkClaimKey.trim();
  const cleanLinkPk =
    rawLinkPk.startsWith('0x') || rawLinkPk.startsWith('0X')
      ? `0x${rawLinkPk.slice(2)}`
      : `0x${rawLinkPk}`;
  const linkWallet = new Wallet(cleanLinkPk);
  const normalizedPass = params.passphrase.normalize('NFKC').trim();

  const forbidden = new Set<string>([linkWallet.address.toLowerCase()]);
  for (const addr of params.forbiddenAddresses ?? []) {
    forbidden.add(addr.toLowerCase());
  }

  const saltDigest = ethersKeccak256(
    AbiCoder.defaultAbiCoder().encode(
      ['string', 'uint256', 'address', 'uint256', 'bytes32'],
      ['cryptoslip-link-keep-salt-v1', BASE_CHAIN_ID, vaultAddr, id, linkWallet.privateKey],
    ),
  );
  const passBytes = toUtf8Bytes(`cryptoslip-link-keep-pass-v1:${normalizedPass}`);
  const saltBytes = getBytes(saltDigest);
  const derivedSeedHex = await scrypt(passBytes, saltBytes, 1 << 14, 8, 1, 32);
  const seedBytes = getBytes(derivedSeedHex);
  for (let counter = 0; counter < 256; counter++) {
    const input = AbiCoder.defaultAbiCoder().encode(
      ['string', 'uint256', 'address', 'uint256', 'uint256'],
      [LINK_SALTED_KEEP_PURPOSE, BASE_CHAIN_ID, vaultAddr, id, counter],
    );
    const candidateKey = computeHmac('sha256', seedBytes, getBytes(input));
    const scalar = BigInt(candidateKey);
    if (scalar > 0n && scalar < SECP256K1_ORDER) {
      const addrLower = computeAddress(candidateKey).toLowerCase();
      if (!forbidden.has(addrLower)) {
        return candidateKey;
      }
    }
  }
  throw new Error('Could not find non-colliding key.');
}

function createBundlerMockFetch(receiptTxHash: Hex, capturedUserOps: Array<Record<string, unknown>>) {
  return async (_url: string, init: RequestInit): Promise<Response> => {
    const body = JSON.parse(String(init.body)) as { method: string; params: unknown[] };
    if (body.method === 'pimlico_getUserOperationGasPrice') {
      return new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          result: {
            fast: { maxFeePerGas: '0x1dcd6500', maxPriorityFeePerGas: '0x1e8480' },
          },
        }),
      );
    }
    if (body.method === 'eth_estimateUserOperationGas') {
      return new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          result: {
            callGasLimit: '0x493e0',
            verificationGasLimit: '0x1fbd0',
            preVerificationGas: '0xfde8',
            paymasterVerificationGasLimit: '0x1fbd0',
            paymasterPostOpGasLimit: '0xea60',
          },
        }),
      );
    }
    if (body.method === 'eth_sendUserOperation') {
      capturedUserOps.push(body.params[0] as Record<string, unknown>);
      return new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          result: keccak256(stringToHex(`uo-${capturedUserOps.length}`)),
        }),
      );
    }
    if (body.method === 'eth_getUserOperationReceipt') {
      return new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          result: {
            success: true,
            receipt: { transactionHash: receiptTxHash },
          },
        }),
      );
    }
    throw new Error(`Unexpected bundler RPC: ${body.method}`);
  };
}

describe('Stage 1.3.B SDK KDF parity, #k hygiene, keepSlip 130B & refundSlipDirect forwarding', () => {
  it('matches client/src/lib/keptSlipRecovery.ts deriveLinkPassphraseKeptKey byte-for-byte', async () => {
    const linkClaimKey = deriveTestKey('stage13-link-claim-key-v33');
    const asciiPass = 'Correct-Horse-42';
    const rawNfkc = '  cafe\u0301-pass99  ';
    const normalizedNfkc = 'caf\u00e9-pass99';

    // 1. Standard ASCII passphrase on v33 and v32
    for (const [vault, slipId] of [
      ['v33', '42'],
      ['v32', '99'],
    ] as const) {
      const sdkKey = await deriveLinkPassphraseKeptKey({
        linkClaimKey,
        passphrase: asciiPass,
        vault,
        slipId,
      });
      const clientKey = await clientReferenceDeriveLinkPassphraseKeptKey({
        linkClaimKey,
        passphrase: asciiPass,
        vault,
        slipId,
      });
      expect(sdkKey.toLowerCase()).toBe(clientKey.toLowerCase());
    }

    // 2. NFKC Unicode normalization + leading/trailing whitespace parity
    const nfkcSdk = await deriveLinkPassphraseKeptKey({
      linkClaimKey: linkClaimKey.slice(2),
      passphrase: rawNfkc,
      vault: 'v33',
      slipId: 777n,
    });
    const nfkcClient = await clientReferenceDeriveLinkPassphraseKeptKey({
      linkClaimKey,
      passphrase: normalizedNfkc,
      vault: 'v33',
      slipId: '777',
    });
    expect(nfkcSdk.toLowerCase()).toBe(nfkcClient.toLowerCase());

    // 3. Collision against forbiddenAddresses skips counter=0 and matches counter=1
    const firstCounterAddress = computeAddress(nfkcSdk);
    const bumpedSdk = await deriveLinkPassphraseKeptKey({
      linkClaimKey,
      passphrase: normalizedNfkc,
      vault: 'v33',
      slipId: '777',
      forbiddenAddresses: [firstCounterAddress],
    });
    const bumpedClient = await clientReferenceDeriveLinkPassphraseKeptKey({
      linkClaimKey,
      passphrase: normalizedNfkc,
      vault: 'v33',
      slipId: '777',
      forbiddenAddresses: [firstCounterAddress],
    });
    expect(bumpedSdk.toLowerCase()).not.toBe(nfkcSdk.toLowerCase());
    expect(bumpedSdk.toLowerCase()).toBe(bumpedClient.toLowerCase());

    // 4. Rejects weak/invalid inputs
    expect(MIN_LINK_KEEP_PASSPHRASE_LENGTH).toBe(8);
    await expect(
      deriveLinkPassphraseKeptKey({ linkClaimKey, passphrase: 'short7!', vault: 'v33', slipId: '1' }),
    ).rejects.toThrow(/at least 8/);
    await expect(
      deriveLinkPassphraseKeptKey({ linkClaimKey, passphrase: '123456789', vault: 'v33', slipId: '1' }),
    ).rejects.toThrow(/letters and numbers/i);
    await expect(
      deriveLinkPassphraseKeptKey({ linkClaimKey, passphrase: 'aaaaaaaaa', vault: 'v33', slipId: '1' }),
    ).rejects.toThrow(/letters and numbers/i);
    await expect(
      deriveLinkPassphraseKeptKey({ linkClaimKey, passphrase: asciiPass, vault: 'v33', slipId: '0' }),
    ).rejects.toThrow(/Invalid original slip number/);
  });

  it('detects and scrubs #k= / ?k= 64-hex claim secrets across link helpers and BoundedAgentPolicy', () => {
    const secretKey = deriveTestKey('stage13-hex-param-secret');
    const bareHex = secretKey.slice(2);
    const fragmentUrl = `https://slip.naraprotocol.io/#k=${secretKey}&id=12`;
    const queryUrl = `https://slip.naraprotocol.io/claim?k=${bareHex}&other=1`;
    const malformedLeakUrl = `not a url /?k=${secretKey}`;

    expect(containsClaimKey(fragmentUrl)).toBe(true);
    expect(containsClaimKey(queryUrl)).toBe(true);
    expect(redactClaimSecretText(fragmentUrl)).not.toContain(bareHex);
    expect(redactClaimSecretText(queryUrl)).not.toContain(bareHex);

    const redactedObj = redactSecretsFromToolOutput({
      err: new Error(`leaked ${fragmentUrl} and ${queryUrl}`),
      nested: { url: queryUrl },
    });
    expect(redactedObj.err.message).not.toContain(bareHex);
    expect(redactedObj.nested.url).not.toContain(bareHex);

    const policy = new BoundedAgentPolicy({ allowedDomains: ['api.trusted.example'] });
    for (const candidate of [malformedLeakUrl, fragmentUrl, queryUrl]) {
      let caught: unknown;
      try {
        policy.assertAllowedDomain(candidate);
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(PolicyViolationError);
      expect((caught as Error).message).not.toContain(bareHex);
    }
  });

  it('keepSlip binds permanent operatorAddress with 130B consent on direct transport, handles 2nd slip, and preserves SIG-02 on Edge Relay fallback', async () => {
    const creator1Key = deriveTestKey('stage13-creator-1');
    const creator2Key = deriveTestKey('stage13-creator-2');
    const operatorKey = deriveTestKey('stage13-operator-key');
    const paymasterSponsorKey = deriveTestKey('stage13-paymaster-sponsor-key');
    const linkKey1 = deriveTestKey('stage13-slip-101-key');
    const linkKey2 = deriveTestKey('stage13-slip-102-key');

    const creator1Addr = privateKeyToAccount(creator1Key).address;
    const creator2Addr = privateKeyToAccount(creator2Key).address;
    const operatorAddr = privateKeyToAccount(operatorKey).address;
    const paymasterSponsorAddr = privateKeyToAccount(paymasterSponsorKey).address;
    const linkAddr1 = privateKeyToAccount(linkKey1).address;
    const linkAddr2 = privateKeyToAccount(linkKey2).address;

    const referrerOnChain = new Map<string, Address>();
    const slips = new Map<
      string,
      { creator: Address; claimSigner: Address; refundBeneficiary: Address; nonce: bigint; refundFeeRequired: boolean }
    >([
      [
        '101',
        {
          creator: creator1Addr,
          claimSigner: linkAddr1,
          refundBeneficiary: creator1Addr,
          nonce: 0n,
          refundFeeRequired: false,
        },
      ],
      [
        '102',
        {
          creator: creator2Addr,
          claimSigner: linkAddr2,
          refundBeneficiary: creator2Addr,
          nonce: 0n,
          refundFeeRequired: false,
        },
      ],
    ]);

    let sponsorUsdcBalance = MIN_CIRCLE_PAYMASTER_USDC_UNITS;
    const makePublicClient = (): PublicClient =>
      ({
        getBlock: async () => ({ timestamp: 1_795_000_100n, number: 29_000_000n }),
        getCode: async () => '0x',
        getTransactionCount: async () => 5,
        estimateFeesPerGas: async () => ({
          maxFeePerGas: 10_000_000n,
          maxPriorityFeePerGas: 1_000_000n,
        }),
        readContract: async (req: { address: Address; functionName: string; args?: readonly unknown[] }) => {
          if (req.functionName === 'balanceOf') {
            const who = String(req.args?.[0] ?? '').toLowerCase();
            // Only paymasterSponsorAddr holds USDC (operatorAddr has 0!) to prove paymaster check uses paymasterSignerKey
            return who === paymasterSponsorAddr.toLowerCase() ? sponsorUsdcBalance : 0n;
          }
          if (req.functionName === 'paused') return false;
          if (req.functionName === 'nonces') {
            if (req.address.toLowerCase() === USDC_BASE_ADDRESS.toLowerCase()) return 0n;
            const row = slips.get(String(req.args?.[0] ?? ''));
            return row ? row.nonce : 0n;
          }
          if (req.functionName === 'getNonce') return 0n;
          if (req.functionName === 'referrerOf') {
            return referrerOnChain.get(String(req.args?.[0] ?? '').toLowerCase()) ?? ZERO_ADDRESS;
          }
          if (req.functionName === 'slips') {
            const row = slips.get(String(req.args?.[0] ?? ''));
            if (!row) return [ZERO_ADDRESS, 0n, 0, 0, ZERO_ADDRESS, ZERO_ADDRESS, 0] as const;
            return [USDC_BASE_ADDRESS, 5_000_000n, 1_795_000_000, 0, row.creator, row.claimSigner, 1] as const;
          }
          if (req.functionName === 'refundBeneficiary') {
            return slips.get(String(req.args?.[0] ?? ''))?.refundBeneficiary ?? ZERO_ADDRESS;
          }
          if (req.functionName === 'refundFeeRequired') {
            return slips.get(String(req.args?.[0] ?? ''))?.refundFeeRequired ?? false;
          }
          throw new Error(`Unhandled readContract: ${req.functionName}`);
        },
        waitForTransactionReceipt: async ({ hash }: { hash: Hex }) => ({
          status: 'success',
          transactionHash: hash,
          blockNumber: 29_000_001n,
          logs: [],
        }),
      }) as unknown as PublicClient;

    // 1. Funded paymaster (with distinct paymasterSignerKey !== referralConsentSigner) binds permanent operatorAddr via 130B signature
    const directCalls: UserOpCall[] = [];
    const capturedUserOps: Array<Record<string, unknown>> = [];
    const tx1Hash = keccak256(stringToHex('stage13-keep-101'));
    const keep1 = await keepSlip({
      publicClient: makePublicClient(),
      slipId: '101',
      claimSigner: linkKey1,
      recoveryMasterKey: operatorKey,
      userMainWallet: operatorAddr,
      bindReferrerOnKeep: true,
      referralConsentSigner: operatorKey,
      paymasterSignerKey: paymasterSponsorKey,
      bundlerUrls: ['https://bundler.example.com/rpc'],
      bundlerFetch: createBundlerMockFetch(tx1Hash, capturedUserOps),
    });

    expect(keep1.txHash).toBe(tx1Hash);
    expect(keep1.boundReferrerHolder).toBe(operatorAddr);
    expect(keep1.attachedReferralConsent).toBe(true);
    expect(keep1.newClaimSigner.toLowerCase()).not.toBe(operatorAddr.toLowerCase());

    const uo1 = capturedUserOps[0]!;
    const decodedUo1 = decodeFunctionData({
      abi: SIMPLE_7702_ACCOUNT_ABI,
      data: uo1.callData as Hex,
    });
    if (decodedUo1.functionName !== 'execute') {
      throw new Error(`Expected execute UserOp call, got ${decodedUo1.functionName}`);
    }
    const acceptCallData = decodedUo1.args[2];
    const decodedAccept1 = decodeFunctionData({
      abi: CRYPTO_SLIP_VAULT_V32_ABI,
      data: acceptCallData,
    });
    if (decodedAccept1.functionName !== 'acceptWithPermit') {
      throw new Error(`Expected acceptWithPermit, got ${decodedAccept1.functionName}`);
    }
    const [aSlipId, aNewHolder, aNewClaimSigner, aKeepEscrowed, , aDeadline, aSig] = decodedAccept1.args;
    expect(aSlipId).toBe(101n);
    expect(aNewHolder).toBe(operatorAddr);
    expect(aNewClaimSigner).toBe(keep1.newClaimSigner);
    expect(aKeepEscrowed).toBe(true);
    expect((aSig.length - 2) / 2).toBe(130);

    // Recover both 65-byte EIP-712 signatures from 130B payload
    const sig1 = `0x${aSig.slice(2, 132)}` as Hex;
    const sig2 = `0x${aSig.slice(132)}` as Hex;
    const acceptRecovered = await recoverTypedDataAddress({
      domain: getVaultDomain('v33'),
      types: ACCEPT_PERMIT_V32_TYPES,
      primaryType: 'AcceptPermit',
      message: {
        slipId: 101n,
        newHolder: operatorAddr,
        newClaimSigner: keep1.newClaimSigner,
        keepEscrowedInVault: true,
        relayer: ZERO_ADDRESS,
        nonce: 0n,
        deadline: aDeadline,
      },
      signature: sig1,
    });
    expect(acceptRecovered).toBe(linkAddr1);

    const consentRecovered = await recoverTypedDataAddress({
      domain: getVaultDomain('v33'),
      types: REFERRAL_CONSENT_V32_TYPES,
      primaryType: 'ReferralConsent',
      message: {
        recipient: operatorAddr,
        slipId: 101n,
        referrer: creator1Addr,
        deadline: aDeadline,
      },
      signature: sig2,
    });
    expect(consentRecovered).toBe(operatorAddr);

    // Simulate on-chain binding + test 2nd slip keep when referrerOf[operatorAddr] is already set!
    referrerOnChain.set(operatorAddr.toLowerCase(), creator1Addr);
    const keep2 = await keepSlip({
      publicClient: makePublicClient(),
      slipId: '102',
      claimSigner: linkKey2,
      recoveryMasterKey: operatorKey,
      userMainWallet: operatorAddr,
      bindReferrerOnKeep: true,
      referralConsentSigner: operatorKey,
      directBroadcast: async (call) => {
        directCalls.push(call);
        return keccak256(stringToHex(`direct-keep-${directCalls.length}`));
      },
    });
    expect(keep2.boundReferrerHolder).toBe(operatorAddr);
    expect(keep2.attachedReferralConsent).toBe(true);
    const decodedAccept2 = decodeFunctionData({
      abi: CRYPTO_SLIP_VAULT_V32_ABI,
      data: directCalls[0]!.data,
    });
    if (decodedAccept2.functionName !== 'acceptWithPermit') {
      throw new Error(`Expected acceptWithPermit, got ${decodedAccept2.functionName}`);
    }
    expect(decodedAccept2.args[1]).toBe(operatorAddr);
    expect(decodedAccept2.args[2]).toBe(keep2.newClaimSigner);

    // 2. Unfunded $0 agent falls back to Edge Relay /api/relay/accept enforcing SIG-02 (newHolder === newClaimSigner)
    sponsorUsdcBalance = 0n;
    const relayedBodies: Array<Record<string, unknown>> = [];
    const relayClient = new RelayGatewayClient({
      gatewayUrls: ['https://relay.example.com'],
      fetchFn: (async (_url: RequestInfo | URL, init?: RequestInit) => {
        relayedBodies.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
        return new Response(
          JSON.stringify({ ok: true, txHash: keccak256(stringToHex('relay-keep-102')) }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }) as typeof fetch,
    });
    const keepRelay = await keepSlip({
      publicClient: makePublicClient(),
      slipId: '102',
      claimSigner: linkKey2,
      recoveryMasterKey: operatorKey,
      userMainWallet: operatorAddr,
      bindReferrerOnKeep: true,
      referralConsentSigner: operatorKey,
      paymasterSignerKey: paymasterSponsorKey,
      mode: 'agent',
      allowHumanRelayInAgentMode: true,
      relayClient,
    });
    expect(keepRelay.transportTier).toBe('relay');
    expect(keepRelay.boundReferrerHolder).toBe(keepRelay.newClaimSigner);
    expect(relayedBodies).toHaveLength(1);
    expect(relayedBodies[0]!.newHolder).toBe(keepRelay.newClaimSigner);
    expect(relayedBodies[0]!.newClaimSigner).toBe(keepRelay.newClaimSigner);
    expect(relayedBodies[0]!.keepEscrowedInVault).toBe(true);
  });

  it('refundSlipDirect supports 0%-fee creator refund + atomic Circle/7702 forward and sequential EOA forward to beneficiaryAddress', async () => {
    const operatorKey = deriveTestKey('stage13-refund-operator');
    const beneficiary = privateKeyToAccount(deriveTestKey('stage13-cold-beneficiary')).address;
    const operatorAccount = privateKeyToAccount(operatorKey);
    const amountUnits = 5_000_000n;

    const slipConfigs = new Map<string, { asset: Address; amount: bigint }>([
      ['301', { asset: USDC_BASE_ADDRESS, amount: amountUnits }],
      ['302', { asset: ZERO_ADDRESS, amount: 2_000_000_000_000_000n }], // native ETH slip
    ]);

    let codeAtAccount: Hex = '0x';
    const makeClient = (): PublicClient =>
      ({
        getBlock: async () => ({ timestamp: 1_795_000_100n, number: 29_000_000n }),
        getCode: async () => codeAtAccount,
        getTransactionCount: async () => 9,
        estimateFeesPerGas: async () => ({
          maxFeePerGas: 10_000_000n,
          maxPriorityFeePerGas: 1_000_000n,
        }),
        readContract: async (req: { address?: Address; functionName: string; args?: readonly unknown[] }) => {
          if (req.functionName === 'balanceOf') return MIN_CIRCLE_PAYMASTER_USDC_UNITS;
          if (req.functionName === 'paused') return false;
          if (req.functionName === 'getNonce') return 0n;
          if (req.functionName === 'nonces') return 0n;
          const row = slipConfigs.get(String(req.args?.[0] ?? ''));
          if (req.functionName === 'slips') {
            return [
              row!.asset,
              row!.amount,
              1_795_000_000,
              0,
              operatorAccount.address,
              beneficiary,
              1,
            ] as const;
          }
          if (req.functionName === 'refundBeneficiary') return operatorAccount.address;
          if (req.functionName === 'refundFeeRequired') return false;
          throw new Error(`Unhandled readContract: ${req.functionName}`);
        },
        waitForTransactionReceipt: async ({ hash }: { hash: Hex }) => ({
          status: 'success',
          transactionHash: hash,
          blockNumber: 29_000_002n,
          logs: [],
        }),
      }) as unknown as PublicClient;

    // 1. Circle Paymaster atomic executeBatch for USDC (refundSlip + ERC20 transfer) & native ETH (refundSlip + ETH send)
    for (const [slipId, expectedTo, expectedValue] of [
      ['301', USDC_BASE_ADDRESS, 0n],
      ['302', beneficiary, 2_000_000_000_000_000n],
    ] as const) {
      const capturedUserOps: Array<Record<string, unknown>> = [];
      const uoTxHash = keccak256(stringToHex(`refund-pm-${slipId}`));
      const res = await refundSlipDirect({
        publicClient: makeClient(),
        slipId,
        paymasterSignerKey: operatorKey,
        useCirclePaymaster: true,
        beneficiaryAddress: beneficiary,
        bundlerUrls: ['https://bundler.example.com/rpc'],
        bundlerFetch: createBundlerMockFetch(uoTxHash, capturedUserOps),
      });
      expect(res.feeUnits).toBe(0n);
      expect(res.recipient).toBe(beneficiary);
      expect(res.sweepTxHash).toBeUndefined();
      const decodedBatch = decodeFunctionData({
        abi: SIMPLE_7702_ACCOUNT_ABI,
        data: capturedUserOps[0]!.callData as Hex,
      });
      if (decodedBatch.functionName !== 'executeBatch') {
        throw new Error(`Expected executeBatch, got ${decodedBatch.functionName}`);
      }
      const calls = decodedBatch.args[0] as readonly { target: Address; value: bigint; data: Hex }[];
      expect(calls).toHaveLength(2);
      const refundDecoded = decodeFunctionData({
        abi: CRYPTO_SLIP_VAULT_V32_ABI,
        data: calls[0]!.data,
      });
      if (refundDecoded.functionName !== 'refundSlip') {
        throw new Error(`Expected refundSlip, got ${refundDecoded.functionName}`);
      }
      expect(refundDecoded.args[0]).toBe(BigInt(slipId));
      expect(calls[1]!.target).toBe(expectedTo);
      expect(calls[1]!.value).toBe(expectedValue);
      if (slipId === '301') {
        const xfer = decodeFunctionData({ abi: ERC20_TRANSFER_TEST_ABI, data: calls[1]!.data });
        expect(xfer.functionName).toBe('transfer');
        expect(xfer.args).toEqual([beneficiary, amountUnits]);
      }
    }

    // 2. Plain EOA sequential refund + ERC20 sweep
    codeAtAccount = '0x';
    const eoaTxs: Array<{ to?: Address; value?: bigint; data?: Hex }> = [];
    const eoaWallet = createWalletClient({
      account: operatorAccount,
      chain: base,
      transport: http('http://127.0.0.1:0'),
    });
    eoaWallet.sendTransaction = (async (tx: { to?: Address; value?: bigint; data?: Hex }) => {
      eoaTxs.push(tx);
      return keccak256(stringToHex(`eoa-tx-${eoaTxs.length}`));
    }) as typeof eoaWallet.sendTransaction;

    const seqRes = await refundSlipDirect({
      publicClient: makeClient(),
      slipId: '301',
      walletClient: eoaWallet,
      beneficiaryAddress: beneficiary,
    });
    expect(seqRes.transportTier).toBe('direct_eoa');
    expect(seqRes.feeUnits).toBe(0n);
    expect(seqRes.recipient).toBe(beneficiary);
    expect(seqRes.sweepTxHash).toBeDefined();
    expect(eoaTxs).toHaveLength(2);
    expect(eoaTxs[0]!.to).toBe(CANONICAL_VAULT_V33_ADDRESS);
    expect(eoaTxs[1]!.to).toBe(USDC_BASE_ADDRESS);

    // 3. Delegated EIP-7702 EOA batches refundSlip + forward atomically in 1 sendTransaction
    codeAtAccount = CANONICAL_SIMPLE_7702_DELEGATION_CODE;
    eoaTxs.length = 0;
    const batch7702Res = await refundSlipDirect({
      publicClient: makeClient(),
      slipId: '301',
      walletClient: eoaWallet,
      beneficiaryAddress: beneficiary,
    });
    expect(batch7702Res.transportTier).toBe('direct_eoa');
    expect(batch7702Res.feeUnits).toBe(0n);
    expect(batch7702Res.sweepTxHash).toBeUndefined();
    expect(eoaTxs).toHaveLength(1);
    expect(eoaTxs[0]!.to).toBe(operatorAccount.address);
    const decoded7702 = decodeFunctionData({
      abi: SIMPLE_7702_ACCOUNT_ABI,
      data: eoaTxs[0]!.data!,
    });
    expect(decoded7702.functionName).toBe('executeBatch');
  });
});

// Touch CANONICAL_VAULT_V32_ADDRESS so v32 import check stays referenced cleanly
void CANONICAL_VAULT_V32_ADDRESS;
