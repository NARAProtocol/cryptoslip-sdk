import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runInNewContext } from 'node:vm';
import {
  decodeFunctionData,
  keccak256,
  parseGwei,
  parseTransaction,
  recoverTransactionAddress,
  recoverTypedDataAddress,
  stringToHex,
  type Address,
  type Hex,
} from 'viem';
import { privateKeyToAccount, privateKeyToAddress } from 'viem/accounts';
import { describe, expect, it } from 'vitest';
import { runCli } from '../cli.js';
import {
  BASE_CHAIN_ID,
  BASE_L1_OPTIMISM_PORTAL_ADDRESS,
  DEFAULT_L1_FORCED_DEADLINE_SECONDS,
  DEFAULT_L1_FORCED_GAS_LIMIT,
  ETHEREUM_L1_CHAIN_ID,
  USDC_BASE_ADDRESS,
  VAULTS,
  ZERO_ADDRESS,
  type VaultTag,
} from '../constants.js';
import {
  OPTIMISM_PORTAL_ABI,
  assertStrictEip55Address,
  broadcastSignedEscapePacket,
  buildCarrierSplitEscapeCall,
  buildDirectEscapeCall,
  buildDirectRefundCall,
  buildL1ForcedEscapeDeposit,
  combineRecoveryShares,
  executeEscapePlan,
  extractRecoveryShares,
  generateEntropyKey,
  parseRecoveryShare,
  parseSignedEscapePacket,
  readOnChainSlipForEscape,
  splitRecoveryKey2of3,
} from '../escape.js';
import { encodeSlipUrl, formatClaimCode, parseSlipUrl } from '../link.js';
import { claimSlip, keepSlip } from '../operations.js';
import {
  CASH_PERMIT_TYPES,
  SPLIT_PERMIT_TYPES,
  computeVaultDomainSeparator,
  deriveKeptSlipNonceKey,
  getVaultDomain,
} from '../permits.js';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../..');
const DEPLOY_HTML = path.join(REPO_ROOT, 'deploy/escape/cryptoslip-escape.html');
const SDK_HTML = path.join(REPO_ROOT, 'packages/sdk/escape/cryptoslip-escape.html');
const CLIENT_HTML = path.join(REPO_ROOT, 'client/public/cryptoslip-escape.html');
const SHA_FILE = path.join(REPO_ROOT, 'deploy/escape/SHA256SUMS.txt');

interface EscapeVmApi {
  VAULTS: Record<VaultTag, { address: Address; name: string; version: string }>;
  L1_PORTAL: Address;
  keccak256Hex: (input: string | Uint8Array) => Hex;
  validateAddressStrict: (a: string) => Address;
  generateNewKey: (extraEntropy?: string) => { privateKey: Hex; address: Address };
  splitRecoveryKey2of3: (
    privateKeyHex: string,
    randomCoeff?: Uint8Array,
    extraEntropy?: string,
  ) => [string, string, string];
  privateKeyToAddress: (pk: string) => Address;
  signDigestRfc6979: (
    digest: Hex | Uint8Array,
    pk: string,
  ) => { r: bigint; s: bigint; yParity: number; v: number; signature: Hex };
  domainSeparator: (vaultOrAddr: VaultTag | Address, chainId?: number, domainVer?: '2' | '3') => Hex;
  cashPermitDigest: (p: {
    vault?: VaultTag;
    vaultAddress?: Address;
    domainVersion?: '2' | '3';
    chainId?: number;
    slipId: bigint | number | string;
    recipient: Address;
    relayer?: Address;
    nonce: bigint | number | string;
    deadline: bigint | number | string;
  }) => Hex;
  splitPermitDigest: (p: {
    vault: VaultTag;
    chainId?: number;
    slipId: bigint | number | string;
    paymentAmount: bigint | number | string;
    merchant: Address;
    changeReceiver: Address;
    newChangeSigner: Address;
    relayer?: Address;
    nonce: bigint | number | string;
    deadline: bigint | number | string;
  }) => Hex;
  encodeCashWithPermitCall: (
    p: {
      slipId: bigint | number | string;
      recipient: Address;
      relayer?: Address;
      deadline: bigint | number | string;
    },
    sig: Hex,
  ) => Hex;
  encodeSplitAndPayCall: (
    p: {
      slipId: bigint | number | string;
      paymentAmount: bigint | number | string;
      merchant: Address;
      changeReceiver: Address;
      newChangeSigner: Address;
      relayer?: Address;
      deadline: bigint | number | string;
    },
    sig: Hex,
  ) => Hex;
  encodeRefundSlipCall: (slipId: bigint | number | string) => Hex;
  encodeL1PortalCall: (p: {
    vault: VaultTag;
    value?: bigint;
    gasLimit?: bigint;
    l2Calldata: Hex;
  }) => Hex;
  signEip1559Tx: (
    tx: {
      chainId: number;
      nonce: bigint | number;
      maxPriorityFeePerGas: bigint;
      maxFeePerGas: bigint;
      gasLimit: bigint;
      to: Address;
      value: bigint;
      data: Hex;
    },
    pk: string,
  ) => Hex;
  combineShares: (shares: string | string[]) => Hex;
  parseSlipLink: (raw: string) => {
    slipId: string;
    vault: VaultTag;
    asset: string;
    claimKey: Hex | null;
    codeSalt: string | null;
    claimCode: string | null;
  } | null;
  deriveCodeWallet: (code: string, saltHex: string) => { privateKey: Hex; address: Address };
  buildSignedPacket: (p: Record<string, unknown>) => Record<string, unknown>;
  parseSignedPacket: (raw: string | Record<string, unknown>) => Record<string, unknown>;
}

function loadEscapeVmApi(): { html: string; api: EscapeVmApi } {
  const activeHtmlPath = existsSync(DEPLOY_HTML) ? DEPLOY_HTML : SDK_HTML;
  const html = readFileSync(activeHtmlPath, 'utf8');
  const m = /<script>([\s\S]*?)<\/script>/.exec(html);
  if (!m?.[1]) {
    throw new Error('Could not locate inline <script> inside deploy/escape/cryptoslip-escape.html');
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
    JSON,
    URLSearchParams,
    atob: (b64: string) => Buffer.from(b64, 'base64').toString('binary'),
    crypto: globalThis.crypto,
    globalThis: {},
  };
  sandbox.globalThis = sandbox;
  runInNewContext(m[1], sandbox);
  const api = sandbox.__CRYPTOSLIP_ESCAPE__ as EscapeVmApi | undefined;
  if (!api) {
    throw new Error('Inline script did not register __CRYPTOSLIP_ESCAPE__');
  }
  return { html, api };
}

function detKey(label: string): Hex {
  return keccak256(stringToHex(`cryptoslip-stage21-test:${label}`));
}

describe('Stage 2.1 Standalone Escape Hatch, 2-of-3 Shamir & CLI', () => {
  it('ships identical LF-only zero-CDN HTML copies matching SHA256SUMS.txt with zero wallet injection', () => {
    const sdkHtml = readFileSync(SDK_HTML, 'utf8');
    const canonicalHtml = existsSync(DEPLOY_HTML) ? readFileSync(DEPLOY_HTML, 'utf8') : sdkHtml;

    expect(sdkHtml).not.toContain('\r\n');
    expect(sdkHtml).toBe(canonicalHtml);
    if (existsSync(CLIENT_HTML)) {
      expect(readFileSync(CLIENT_HTML, 'utf8')).toBe(canonicalHtml);
    }

    if (existsSync(SHA_FILE)) {
      const sums = readFileSync(SHA_FILE, 'utf8');
      const expectedSha = createHash('sha256').update(canonicalHtml, 'utf8').digest('hex');
      expect(sums.trim()).toBe(`${expectedSha}  cryptoslip-escape.html`);
    }

    // Strictly zero external CDNs, injected wallets, or cookies
    expect(sdkHtml).not.toMatch(/<script[^>]+src=/i);
    expect(sdkHtml).not.toMatch(/<link[^>]+rel="stylesheet"/i);
    for (const forbidden of [
      'window.ethereum',
      'eip6963',
      'eth_requestAccounts',
      'eth_sendTransaction',
      'document.cookie',
    ]) {
      expect(sdkHtml).not.toContain(forbidden);
    }
  });

  it('VM crypto parity: keccak256, secp256k1 addresses, and 12-char scrypt code derivation match viem/SDK byte-for-byte', async () => {
    const { api } = loadEscapeVmApi();

    for (const sample of ['', 'hello', 'A'.repeat(136), 'CryptoSLIP-multi-block-keccak-'.repeat(7)]) {
      expect(api.keccak256Hex(sample)).toBe(keccak256(stringToHex(sample)));
    }
    expect(api.keccak256Hex('0x1234abcd')).toBe(keccak256('0x1234abcd'));

    for (let i = 1; i <= 5; i++) {
      const pk = detKey(`addr-${i}`);
      expect(api.privateKeyToAddress(pk)).toBe(privateKeyToAddress(pk));
    }

    const saltHex = keccak256(stringToHex('stage21-salt')).slice(2, 34);
    const code = 'ABCD-EFGH-JKLM';
    const htmlDerived = api.deriveCodeWallet(code, saltHex);
    const { deriveCodeWallet: sdkDeriveCodeWallet } = await import('../link.js');
    const sdkDerived = await sdkDeriveCodeWallet(code, saltHex);
    expect(htmlDerived.privateKey).toBe(sdkDerived.privateKey);
    expect(htmlDerived.address).toBe(sdkDerived.address);
  });

  it('VM crypto parity: RFC 6979 CashPermit signatures and cashWithPermit calldata match viem/@cryptoslip/sdk across ALL 4 vaults (v33, v32, v3, v2)', async () => {
    const { api } = loadEscapeVmApi();
    const claimKey = detKey('claim-all-vaults');
    const recipient = privateKeyToAddress(detKey('recipient-1'));
    const slipId = 987654321n;
    const nonce = 3n;
    const deadline = 1_900_000_000n;

    for (const vault of ['v33', 'v32', 'v3', 'v2'] as const) {
      const sdkBuilt = await buildDirectEscapeCall({
        vault,
        slipId,
        recipient,
        claimKey,
        nonce,
        deadline,
      });

      const digest = api.cashPermitDigest({
        vault,
        chainId: BASE_CHAIN_ID,
        slipId,
        recipient,
        relayer: ZERO_ADDRESS,
        nonce,
        deadline,
      });
      expect(digest).toBe(sdkBuilt.digest);

      const signed = api.signDigestRfc6979(digest, claimKey);
      expect(signed.signature).toBe(sdkBuilt.signature);

      const recovered = await recoverTypedDataAddress({
        domain: getVaultDomain(vault, BASE_CHAIN_ID),
        types: CASH_PERMIT_TYPES,
        primaryType: 'CashPermit',
        message: {
          slipId,
          recipient,
          relayer: ZERO_ADDRESS,
          nonce,
          deadline,
        },
        signature: signed.signature,
      });
      expect(recovered).toBe(privateKeyToAddress(claimKey));

      const calldata = api.encodeCashWithPermitCall(
        { slipId, recipient, relayer: ZERO_ADDRESS, deadline },
        signed.signature,
      );
      expect(calldata).toBe(sdkBuilt.calldata);
    }
  });

  it('VM crypto parity: SplitPermit + splitAndPayWithPermit carrier split, refundSlip, EIP-1559 raw tx (Base & L1), and OptimismPortal depositTransaction match byte-for-byte', async () => {
    const { api } = loadEscapeVmApi();
    const claimKey = detKey('carrier-claim');
    const recipient = privateKeyToAddress(detKey('carrier-recipient'));
    const carrier = privateKeyToAddress(detKey('carrier-helper'));
    const gasKey = detKey('gas-payer');
    const gasAccount = privateKeyToAccount(gasKey);

    const slipId = 424242n;
    const slipAmount = 5_000_000n;
    const carrierFee = 100_000n;
    const nonce = 2n;
    const deadline = 1_900_000_000n;

    const sdkCarrier = await buildCarrierSplitEscapeCall({
      vault: 'v33',
      assetOrAddress: 'USDC',
      slipId,
      slipAmount,
      recipient,
      carrier,
      carrierFee,
      claimKey,
      nonce,
      deadline,
    });
    expect(sdkCarrier.paymentAmount).toBe(4_900_000n);
    expect(sdkCarrier.carrierFee).toBe(100_000n);

    const htmlSplitDigest = api.splitPermitDigest({
      vault: 'v33',
      chainId: BASE_CHAIN_ID,
      slipId,
      paymentAmount: 4_900_000n,
      merchant: recipient,
      changeReceiver: carrier,
      newChangeSigner: carrier,
      relayer: ZERO_ADDRESS,
      nonce,
      deadline,
    });
    expect(htmlSplitDigest).toBe(sdkCarrier.digest);

    const htmlSplitSig = api.signDigestRfc6979(htmlSplitDigest, claimKey);
    expect(htmlSplitSig.signature).toBe(sdkCarrier.signature);

    const htmlSplitCall = api.encodeSplitAndPayCall(
      {
        slipId,
        paymentAmount: 4_900_000n,
        merchant: recipient,
        changeReceiver: carrier,
        newChangeSigner: carrier,
        relayer: ZERO_ADDRESS,
        deadline,
      },
      htmlSplitSig.signature,
    );
    expect(htmlSplitCall).toBe(sdkCarrier.calldata);

    const recoveredSplitSigner = await recoverTypedDataAddress({
      domain: getVaultDomain('v33', BASE_CHAIN_ID),
      types: SPLIT_PERMIT_TYPES,
      primaryType: 'SplitPermit',
      message: {
        slipId,
        paymentAmount: 4_900_000n,
        merchant: recipient,
        changeReceiver: carrier,
        newChangeSigner: carrier,
        relayer: ZERO_ADDRESS,
        nonce,
        deadline,
      },
      signature: htmlSplitSig.signature,
    });
    expect(recoveredSplitSigner).toBe(privateKeyToAddress(claimKey));

    // refundSlip parity
    const sdkRefund = buildDirectRefundCall({ vault: 'v33', slipId });
    expect(api.encodeRefundSlipCall(slipId)).toBe(sdkRefund.calldata);

    // L1 OptimismPortalProxy depositTransaction parity
    const sdkL1 = buildL1ForcedEscapeDeposit({
      vault: 'v33',
      l2Calldata: sdkCarrier.calldata,
      gasLimit: DEFAULT_L1_FORCED_GAS_LIMIT,
      deadline: 1_900_000_000n + BigInt(DEFAULT_L1_FORCED_DEADLINE_SECONDS),
      nowSeconds: 1_900_000_000n,
    });
    expect(sdkL1.portalAddress).toBe(BASE_L1_OPTIMISM_PORTAL_ADDRESS);
    expect(sdkL1.chainId).toBe(ETHEREUM_L1_CHAIN_ID);
    const htmlL1 = api.encodeL1PortalCall({
      vault: 'v33',
      value: 0n,
      gasLimit: DEFAULT_L1_FORCED_GAS_LIMIT,
      l2Calldata: htmlSplitCall,
    });
    expect(htmlL1).toBe(sdkL1.calldata);
    const decodedPortal = decodeFunctionData({
      abi: OPTIMISM_PORTAL_ABI,
      data: htmlL1,
    });
    expect(decodedPortal.functionName).toBe('depositTransaction');
    expect(decodedPortal.args[0]).toBe(VAULTS.v33.address);
    expect(decodedPortal.args[2]).toBe(DEFAULT_L1_FORCED_GAS_LIMIT);
    expect(decodedPortal.args[3]).toBe(false);
    expect(decodedPortal.args[4]).toBe(sdkCarrier.calldata);

    // Enforces >= 24h window on L1 forced inclusion
    expect(() =>
      buildL1ForcedEscapeDeposit({
        vault: 'v33',
        l2Calldata: sdkCarrier.calldata,
        deadline: 1_900_003_600n,
        nowSeconds: 1_900_000_000n,
      }),
    ).toThrow(/24 hours/);

    // EIP-1559 Type-2 raw tx parity vs viem on both Base (8453) and Ethereum L1 (1)
    for (const txParams of [
      {
        chainId: BASE_CHAIN_ID,
        nonce: 7,
        maxPriorityFeePerGas: 10_000_000n,
        maxFeePerGas: 50_000_000n,
        gasLimit: 250_000n,
        to: VAULTS.v33.address,
        value: 0n,
        data: htmlSplitCall,
      },
      {
        chainId: ETHEREUM_L1_CHAIN_ID,
        nonce: 0,
        maxPriorityFeePerGas: 1_500_000_000n,
        maxFeePerGas: 25_000_000_000n,
        gasLimit: 350_000n,
        to: BASE_L1_OPTIMISM_PORTAL_ADDRESS,
        value: 0n,
        data: htmlL1,
      },
    ]) {
      const htmlRawTx = api.signEip1559Tx(txParams, gasKey);
      const viemRawTx = await gasAccount.signTransaction({
        type: 'eip1559',
        chainId: txParams.chainId,
        nonce: txParams.nonce,
        maxPriorityFeePerGas: txParams.maxPriorityFeePerGas,
        maxFeePerGas: txParams.maxFeePerGas,
        gas: txParams.gasLimit,
        to: txParams.to,
        value: txParams.value,
        data: txParams.data,
      });
      expect(htmlRawTx).toBe(viemRawTx);
      const parsedTx = parseTransaction(htmlRawTx);
      expect(parsedTx.type).toBe('eip1559');
      expect(parsedTx.chainId).toBe(txParams.chainId);
      expect(await recoverTransactionAddress({ serializedTransaction: htmlRawTx as `0x02${string}` })).toBe(
        gasAccount.address,
      );
    }
  });

  it('2-of-3 Shamir CS23 shares reconstruct across all 3 pairs, match HTML combiner, and reject single or tampered shares', () => {
    const { api } = loadEscapeVmApi();
    const secret = detKey('shamir-wallet-root');
    const coeff = Buffer.from(detKey('shamir-coeff').slice(2), 'hex');
    const [p1, p2, p3] = splitRecoveryKey2of3(secret, coeff);

    expect(p1).toMatch(/^CS23-1-(?:[0-9A-HJ-KM-NP-TV-Z]{4}-){13}[0-9A-HJ-KM-NP-TV-Z]{4}$/);
    expect(p2.startsWith('CS23-2-')).toBe(true);
    expect(p3.startsWith('CS23-3-')).toBe(true);

    // Every pair matches secret
    expect(combineRecoveryShares([p1, p2])).toBe(secret);
    expect(combineRecoveryShares([p1, p3])).toBe(secret);
    expect(combineRecoveryShares([p2, p3])).toBe(secret);
    expect(api.combineShares(`${p1}\n${p3}`)).toBe(secret);

    // OCR normalization & arbitrary prose extraction
    const noisy = `First safe place:\n${p2.toLowerCase().replace(/0/g, 'o').replace(/1/g, 'l')}\nLots of unrelated notes here! Part 3:\n${p3}`;
    const extracted = extractRecoveryShares(noisy);
    expect(extracted).toHaveLength(2);
    expect(combineRecoveryShares(extracted)).toBe(secret);

    // Single share or duplicate share rejected
    expect(() => combineRecoveryShares([p1])).toThrow();
    expect(() => combineRecoveryShares([p1, p1])).toThrow();

    // Tampered character rejected via CRC-16
    const lastChar = p1.slice(-1);
    const altered = p1.slice(0, -1) + (lastChar === 'Z' ? 'Y' : 'Z');
    expect(parseRecoveryShare(altered)).toBeNull();
    expect(() => combineRecoveryShares([altered, p2])).toThrow();
  });

  it('parses canonical + compact slip URLs consistently across SDK and standalone HTML', () => {
    const { api } = loadEscapeVmApi();
    const openKey = detKey('open-link-key');
    const builtOpen = encodeSlipUrl({
      id: '777',
      amount: 12.5,
      asset: 'USDC',
      mode: 'open',
      vault: 'v33',
      claimKey: openKey,
    });
    const sdkParsedOpen = parseSlipUrl(builtOpen.sovereignUrl);
    const htmlParsedOpen = api.parseSlipLink(builtOpen.sovereignUrl);
    expect(sdkParsedOpen?.id).toBe('777');
    expect(htmlParsedOpen?.slipId).toBe('777');
    expect(htmlParsedOpen?.vault).toBe('v33');
    expect(htmlParsedOpen?.claimKey).toBe(openKey);

    const saltHex = keccak256(stringToHex('link-salt')).slice(2, 34);
    const formattedCode = formatClaimCode('WXYZ23456789');
    const builtCode = encodeSlipUrl({
      id: '888',
      amount: 0.002,
      asset: 'ETH',
      mode: 'code',
      vault: 'v32',
      codeSalt: saltHex,
    });
    const codeUrlWithFrag = `${builtCode.sovereignUrl}&code=${formattedCode}`;
    const htmlParsedCode = api.parseSlipLink(codeUrlWithFrag);
    expect(htmlParsedCode?.slipId).toBe('888');
    expect(htmlParsedCode?.vault).toBe('v32');
    expect(htmlParsedCode?.asset).toBe('ETH');
    expect(htmlParsedCode?.codeSalt).toBe(saltHex);
    expect(htmlParsedCode?.claimCode).toBe(formattedCode);
  });

  it('executeEscapePlan automatically resolves kept slip nonce key from 2-of-3 wallet shares & CLI runs safe dry-run with zero secret leaks', async () => {
    const walletRoot = detKey('kept-wallet-root');
    const slipId = 555n;
    const nonce = 1n;
    const keptSignerKey = deriveKeptSlipNonceKey(walletRoot, 'v33', slipId, nonce);
    const keptSignerAddr = privateKeyToAddress(keptSignerKey);
    const recipient = privateKeyToAddress(detKey('kept-recipient'));
    const carrier = privateKeyToAddress(detKey('kept-carrier'));
    const shares = splitRecoveryKey2of3(walletRoot);

    const mockPublicClient = {
      readContract: async ({ functionName }: { functionName: string }) => {
        if (functionName === 'nonces') return nonce;
        if (functionName === 'slips') {
          return [
            '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
            2_500_000n,
            1_700_000_000,
            0,
            carrier,
            keptSignerAddr,
            1,
          ];
        }
        throw new Error(`Unexpected readContract ${functionName}`);
      },
    };

    const plan = await executeEscapePlan({
      mode: 'direct',
      vault: 'v33',
      slipId,
      recipient,
      shares: [shares[0], shares[2]],
      publicClient: mockPublicClient as never,
      nowSeconds: 1_900_000_000n,
    });
    expect(plan.broadcast).toBe(false);
    expect(plan.claimAddress).toBe(keptSignerAddr);
    expect(plan.to).toBe(VAULTS.v33.address);

    // CLI JSON dry-run tests across direct, carrier-split, l1-force, and --html without leaking secrets
    const tmpDir = mkdtempSync(path.join(tmpdir(), 'cs-cli-'));
    try {
      const htmlTarget = path.join(tmpDir, 'out-escape.html');
      const outHtml: string[] = [];
      const errHtml: string[] = [];
      const codeHtml = await runCli(['escape', '--html', htmlTarget, '--json'], {
        stdout: (l) => outHtml.push(l),
        stderr: (l) => errHtml.push(l),
      });
      expect(codeHtml).toBe(0);
      expect(errHtml).toEqual([]);
      expect(existsSync(htmlTarget)).toBe(true);
      expect(JSON.parse(outHtml.join('\n')).sha256).toHaveLength(64);

      const carrierOut: string[] = [];
      const carrierErr: string[] = [];
      const carrierExit = await runCli(
        [
          'escape',
          '--vault',
          'v33',
          '--slip-id',
          '555',
          '--to',
          recipient,
          '--carrier',
          carrier,
          '--carrier-fee',
          '100000',
          '--shares',
          `${shares[0]},${shares[1]}`,
          '--json',
        ],
        {
          stdout: (l) => carrierOut.push(l),
          stderr: (l) => carrierErr.push(l),
          publicClient: mockPublicClient as never,
          nowSeconds: 1_900_000_000n,
        },
      );
      expect(carrierExit).toBe(0);
      expect(carrierErr).toEqual([]);
      const combinedOut = carrierOut.join('\n');
      const parsedOut = JSON.parse(combinedOut);
      expect(parsedOut.mode).toBe('carrier-split');
      expect(parsedOut.broadcast).toBe(false);
      expect(parsedOut.paymentAmount).toBe('2400000');
      expect(parsedOut.carrierFee).toBe('100000');
      // Zero secret leakage to CLI output
      expect(combinedOut).not.toContain(walletRoot.slice(2));
      expect(combinedOut).not.toContain(keptSignerKey.slice(2));
      expect(combinedOut).not.toContain(shares[0]);
      expect(combinedOut).not.toContain('CS23-');

      // Scrub sensitive strings even on CLI errors
      const errOut: string[] = [];
      const badExit = await runCli(
        ['escape', '--link', `https://cryptoslip.eth.limo/#slip_1_5_open_v33_k${walletRoot.slice(2)}`],
        {
          stdout: () => {},
          stderr: (l) => errOut.push(l),
        },
      );
      expect(badExit).toBe(1);
      expect(errOut.join('\n')).not.toContain(walletRoot.slice(2));
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe('Stage 2.2 Air-Gap Tails USB, EIP-55, Extra Entropy, suppressReferrer & Custom Networks', () => {
  it('Two-device Air-Gap workflow: offline Tails signs raw packet without network, online host broadcasts with zero private keys', async () => {
    const { api } = loadEscapeVmApi();
    const claimKey = detKey('airgap-claim');
    const recipient = privateKeyToAddress(detKey('airgap-recipient'));
    const gasKey = detKey('airgap-gas');
    const slipId = 9001n;

    // 1. Offline sign via executeEscapePlan (no publicClient, no RPC call!)
    const offlinePlan = await executeEscapePlan({
      mode: 'direct',
      vault: 'v33',
      slipId,
      recipient,
      claimKey,
      slipNonce: 4n,
      deadline: 1_950_000_000n,
      nowSeconds: 1_949_999_000n,
      gasKey,
      txNonce: 12n,
      maxFeePerGas: parseGwei('0.05'),
      maxPriorityFeePerGas: parseGwei('0.01'),
      gasLimit: 220_000n,
      broadcast: false,
    });
    expect(offlinePlan.broadcast).toBe(false);
    expect(offlinePlan.signedRawTx?.startsWith('0x02')).toBe(true);
    expect(offlinePlan.packet.format).toBe('cryptoslip-signed-escape-v1');
    expect(offlinePlan.packet.signedRawTx).toBe(offlinePlan.signedRawTx);

    const packetJson = JSON.stringify(offlinePlan.packet);
    expect(packetJson).not.toContain(claimKey.slice(2));
    expect(packetJson).not.toContain(gasKey.slice(2));

    // Reject packets carrying secret keys on both SDK and HTML VM
    const poisonedPacket = JSON.stringify({ ...offlinePlan.packet, privateKey: claimKey });
    expect(() => parseSignedEscapePacket(poisonedPacket)).toThrow(/sensitive key field/i);
    expect(() => api.parseSignedPacket(poisonedPacket)).toThrow(/secret/i);
    expect(api.parseSignedPacket(packetJson).signedRawTx).toBe(offlinePlan.signedRawTx);

    // 2. CLI offline --packet-out -> online --broadcast-signed (mocked fetch RPC)
    const tmpDir = mkdtempSync(path.join(tmpdir(), 'cs-airgap-'));
    try {
      const pktPath = path.join(tmpDir, 'signed-escape.json');
      const signExit = await runCli(
        [
          'escape',
          '--vault',
          'v33',
          '--slip-id',
          '9001',
          '--to',
          recipient,
          '--claim-key',
          claimKey,
          '--nonce',
          '4',
          '--deadline',
          '1950000000',
          '--gas-key',
          gasKey,
          '--tx-nonce',
          '12',
          '--max-fee-gwei',
          '0.05',
          '--priority-fee-gwei',
          '0.01',
          '--gas-limit',
          '220000',
          '--packet-out',
          pktPath,
          '--json',
        ],
        { stdout: () => {}, stderr: () => {}, nowSeconds: 1_949_999_000n },
      );
      expect(signExit).toBe(0);
      const writtenPkt = readFileSync(pktPath, 'utf8');
      expect(writtenPkt).not.toContain(claimKey.slice(2));
      expect(writtenPkt).not.toContain(gasKey.slice(2));

      const rpcRequests: Array<{ method: string; params: unknown[] }> = [];
      const mockFetch = (async (_url: string, init?: { body?: string }) => {
        const body = JSON.parse(String(init?.body ?? '{}')) as { method: string; params: unknown[] };
        rpcRequests.push(body);
        return {
          json: async () => ({
            jsonrpc: '2.0',
            id: 1,
            result: keccak256(stringToHex('airgap-broadcast-tx')),
          }),
        } as unknown as Response;
      }) as typeof fetch;

      // Online host holds ZERO private keys
      const bcastOut: string[] = [];
      const bcastExit = await runCli(
        ['escape', '--broadcast-signed', pktPath, '--rpc', 'https://rpc.example.invalid', '--json'],
        { stdout: (l) => bcastOut.push(l), stderr: () => {}, fetchImpl: mockFetch },
      );
      expect(bcastExit).toBe(0);
      expect(rpcRequests).toHaveLength(1);
      expect(rpcRequests[0]!.method).toBe('eth_sendRawTransaction');
      expect(rpcRequests[0]!.params[0]).toBe(JSON.parse(writtenPkt).signedRawTx);

      const directRes = await broadcastSignedEscapePacket({
        packet: writtenPkt,
        dryRun: true,
      });
      expect(directRes.broadcast).toBe(false);
      expect(directRes.hasSignedRawTx).toBe(true);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('enforces strict EIP-55 checksum on mixed-case addresses and supports extra entropy generation/splitting across SDK & HTML', () => {
    const { api } = loadEscapeVmApi();
    const valid = privateKeyToAddress(detKey('eip55-target'));
    expect(assertStrictEip55Address(valid)).toBe(valid);
    expect(assertStrictEip55Address(valid.toLowerCase())).toBe(valid);
    expect(api.validateAddressStrict(valid)).toBe(valid);

    // Flip case on one alphabetic char in checksummed address -> hijacked/typo mixed-case rejected
    const badMixed =
      '0x' +
      valid
        .slice(2)
        .replace(/[a-fA-F]/, (ch) => (ch === ch.toLowerCase() ? ch.toUpperCase() : ch.toLowerCase()));
    expect(badMixed).not.toBe(valid);
    expect(() => assertStrictEip55Address(badMixed)).toThrow(/checksum/i);
    expect(() => api.validateAddressStrict(badMixed)).toThrow(/checksum/i);

    const k1 = generateEntropyKey('dice:4-6-1-3-99');
    const htmlKey = api.generateNewKey('coin:H-T-H-H-42');
    expect(privateKeyToAddress(k1)).toMatch(/^0x[0-9a-fA-F]{40}$/);
    expect(privateKeyToAddress(htmlKey.privateKey)).toBe(htmlKey.address);

    const sdkShares = splitRecoveryKey2of3(k1, undefined, 'extra-user-entropy-A');
    const htmlShares = api.splitRecoveryKey2of3(k1, undefined, 'extra-user-entropy-B');
    expect(combineRecoveryShares([sdkShares[0], sdkShares[2]])).toBe(k1);
    expect(api.combineShares(`${htmlShares[1]}\n${htmlShares[2]}`)).toBe(k1);
  });

  it('suppressReferrer omits 130B consent on claimSlip/keepSlip/escape and blocks msg.sender === recipient self-binding', async () => {
    const creatorKey = detKey('privacy-creator');
    const creatorAddr = privateKeyToAddress(creatorKey);
    const recipientKey = detKey('privacy-recipient');
    const recipientAddr = privateKeyToAddress(recipientKey);
    const otherGasKey = detKey('privacy-relayer-eoa');
    const slipKey = detKey('privacy-slip-signer');
    const slipAddr = privateKeyToAddress(slipKey);

    const mockPublicClient = {
      getBlock: async () => ({ timestamp: 1_900_000_000n }),
      readContract: async ({ functionName }: { functionName: string }) => {
        if (functionName === 'slips') {
          return [USDC_BASE_ADDRESS, 2_000_000n, 1_899_999_000, 0, creatorAddr, slipAddr, 1];
        }
        if (functionName === 'nonces') return 0n;
        if (functionName === 'refundBeneficiary') return creatorAddr;
        if (functionName === 'refundFeeRequired') return false;
        throw new Error(`Unexpected readContract ${functionName}`);
      },
    };

    // 1. Direct broadcast from recipient itself throws when suppressReferrer: true
    await expect(
      claimSlip({
        publicClient: mockPublicClient as never,
        slipId: 101n,
        claimSigner: slipKey,
        recipient: recipientAddr,
        recipientSigner: recipientKey,
        suppressReferrer: true,
        walletClient: { account: { address: recipientAddr } } as never,
      }),
    ).rejects.toThrow(/suppressReferrer/);

    await expect(
      executeEscapePlan({
        mode: 'direct',
        slipId: 101n,
        recipient: recipientAddr,
        claimKey: slipKey,
        slipNonce: 0n,
        suppressReferrer: true,
        gasKey: recipientKey,
        nowSeconds: 1_900_000_000n,
      }),
    ).rejects.toThrow(/suppressReferrer/);

    // 2. With a separate gas payer + suppressReferrer: true -> strictly 65-byte permit sig (no 130B consent)
    const sentDatas: Hex[] = [];
    const claimed = await claimSlip({
      publicClient: mockPublicClient as never,
      slipId: 101n,
      claimSigner: slipKey,
      recipient: recipientAddr,
      recipientSigner: recipientKey,
      suppressReferrer: true,
      mode: 'human',
      relayClient: {
        postRelay: async (_path: string, body: Record<string, unknown>) => {
          sentDatas.push(String(body.signature) as Hex);
          return {
            txHash: keccak256(stringToHex('ok')),
            gatewayUrl: 'https://relay.example.invalid',
          };
        },
      } as never,
    });
    expect(sentDatas).toHaveLength(1);
    expect(claimed.attachedReferralConsent).toBe(false);
    expect((claimed.signature.length - 2) / 2).toBe(65);

    const kept = await keepSlip({
      publicClient: mockPublicClient as never,
      slipId: 101n,
      claimSigner: slipKey,
      vault: 'v33',
      userMainWallet: recipientAddr,
      recoveryMasterKey: otherGasKey,
      bindReferrerOnKeep: true,
      referralConsentSigner: otherGasKey,
      suppressReferrer: true,
      directBroadcast: async () => keccak256(stringToHex('keep-ok')),
      walletClient: { account: { address: otherGasKey ? privateKeyToAddress(otherGasKey) : creatorAddr } } as never,
    });
    expect(kept.attachedReferralConsent).toBe(false);
    expect(kept.boundReferrerHolder).toBeUndefined();
  });

  it('supports custom chainId + vaultAddress across SDK and HTML VM and reads strictly a single slipId per RPC call', async () => {
    const { api } = loadEscapeVmApi();
    const customVault = privateKeyToAddress(detKey('future-l1-vault'));
    const claimKey = detKey('custom-net-claim');
    const recipient = privateKeyToAddress(detKey('custom-net-dest'));

    const sdkCall = await buildDirectEscapeCall({
      slipId: 88n,
      recipient,
      claimKey,
      nonce: 2n,
      deadline: 1_950_000_000n,
      chainId: ETHEREUM_L1_CHAIN_ID,
      vaultAddress: customVault,
      domainVersion: '3',
    });

    expect(api.domainSeparator(customVault, ETHEREUM_L1_CHAIN_ID, '3')).toBe(
      computeVaultDomainSeparator(customVault, ETHEREUM_L1_CHAIN_ID),
    );
    const htmlDigest = api.cashPermitDigest({
      vaultAddress: customVault,
      domainVersion: '3',
      chainId: ETHEREUM_L1_CHAIN_ID,
      slipId: 88n,
      recipient,
      relayer: ZERO_ADDRESS,
      nonce: 2n,
      deadline: 1_950_000_000n,
    });
    expect(htmlDigest).toBe(sdkCall.digest);
    const htmlSig = api.signDigestRfc6979(htmlDigest, claimKey);
    expect(htmlSig.signature).toBe(sdkCall.signature);
    expect(sdkCall.to).toBe(customVault);
    expect(sdkCall.chainId).toBe(ETHEREUM_L1_CHAIN_ID);

    // Strictly single-slip RPC reads only (slips + nonces for slip 88, zero totalSlips enumeration)
    const calls: Array<{ functionName: string; address: Address; args: readonly unknown[] }> = [];
    const singleSlipClient = {
      readContract: async (req: { functionName: string; address: Address; args: readonly unknown[] }) => {
        calls.push(req);
        if (req.functionName === 'slips') {
          return [USDC_BASE_ADDRESS, 1_000_000n, 1_800_000_000, 0, recipient, privateKeyToAddress(claimKey), 1];
        }
        if (req.functionName === 'nonces') return 2n;
        throw new Error(`Unexpected scan call: ${req.functionName}`);
      },
    };
    const state = await readOnChainSlipForEscape({
      slipId: 88n,
      vaultAddress: customVault,
      chainId: ETHEREUM_L1_CHAIN_ID,
      publicClient: singleSlipClient as never,
    });
    expect(state.vaultAddress).toBe(customVault);
    expect(state.nonce).toBe(2n);
    expect(calls.map((c) => `${c.functionName}:${String(c.args[0])}`)).toEqual(['slips:88', 'nonces:88']);
  });
});
