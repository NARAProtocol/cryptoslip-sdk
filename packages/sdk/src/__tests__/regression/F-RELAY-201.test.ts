// PoC for F-RELAY-201 (run sdk-mcp-2026-11-22). Runs from packages/sdk/src/__tests__/_poc/ through poc_run.
//
// Claim under test: verifyPaymentReceiptOnChain (packages/sdk/src/receipts.ts:452) returns valid for a `keep` or a
// `mint` receipt whose recipient got no money, with the net amount the submitter wrote into the bundle.
//   - keep branch, receipts.ts:667-675: only SlipAccepted(slipId, newHolder == recipient) is matched. No amount.
//   - mint branch, receipts.ts:656-665: SlipMinted amount == netAmount is matched. The recipient is never tied to
//     the chain (the Transfer scan at receipts.ts:591-592 counts transfers INTO the vault, and no check reads it
//     for mint).
//   - receipts.ts:480-482 and 504-506 compare expectedRecipient and minNetAmount with the bundle's own fields.
//   - receipts.ts:767-771 reports the bundle's amounts as verified.
//
// The chain state below is what the V3.2 vault emits (contracts/src/next/CryptoSlipProtocolV32.sol:1013 for
// SlipAccepted, :1573 for SlipMinted). In acceptWithPermit with keepEscrowedInVault = true, `newHolder` is stored
// nowhere: it only appears in the event (CryptoSlipProtocolV32.sol:937-1013). No USDC moves to anyone.
//
// The test asserts the SECURE behaviour: neither receipt is accepted as proof that the merchant was paid
// 1000 USDC. It fails at the baseline if the record is true.

import { expect, it } from 'vitest';
import { encodeAbiParameters, encodeEventTopics, keccak256, parseAbiParameters, stringToHex, type Hex } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';

import { CRYPTO_SLIP_VAULT_V32_ABI, ERC20_PERMIT_EIP3009_ABI } from '../../abi.js';
import { CANONICAL_VAULT_V33_ADDRESS, SlipStatus, USDC_BASE_ADDRESS } from '../../constants.js';
import {
  verifyPaymentReceiptOnChain,
  type PaymentReceiptBundleV1,
  type PaymentReceiptTxReceiptLike,
  type ReceiptVerificationPublicClient,
} from '../../receipts.js';

it('F-RELAY-201: receipt verification refuses a keep or mint receipt as proof that the merchant was paid, when no money reached the merchant', async () => {
  // Fresh addresses made at run time. No key is printed or stored.
  const attacker = privateKeyToAccount(generatePrivateKey()).address; // the payer, creator of both slips
  const attackerClaimKey = privateKeyToAccount(generatePrivateKey()).address; // a second key the payer controls
  const merchant = privateKeyToAccount(generatePrivateKey()).address; // the party that relies on the receipt

  const BLOCK = 38_700_001;
  const BLOCK_TS = 1_795_400_000;
  const CLAIMED = 1_000_000_000n; // 1000 USDC in the bundle
  const KEEP_SLIP_ID = 777n;
  const KEEP_SLIP_REAL_AMOUNT = 100_000n; // 0.10 USDC: the slip the payer really kept
  const MINT_SLIP_ID = 778n;

  const keepTx = keccak256(stringToHex('F-RELAY-201-keep-tx')) as Hex;
  const mintTx = keccak256(stringToHex('F-RELAY-201-mint-tx')) as Hex;

  // --- keep: acceptWithPermit(777, newHolder = merchant, newClaimSigner = attackerClaimKey, keepEscrowedInVault = true)
  const acceptedTopics = encodeEventTopics({
    abi: CRYPTO_SLIP_VAULT_V32_ABI,
    eventName: 'SlipAccepted',
    args: { slipId: KEEP_SLIP_ID, previousOwner: attacker, newHolder: merchant },
  }) as Hex[];
  const acceptedData = encodeAbiParameters(parseAbiParameters('address, bool'), [attackerClaimKey, true]);

  // --- mint: the payer mints a 1000 USDC slip whose claim key is their own; USDC goes payer -> vault, none to merchant
  const mintedTopics = encodeEventTopics({
    abi: CRYPTO_SLIP_VAULT_V32_ABI,
    eventName: 'SlipMinted',
    args: { slipId: MINT_SLIP_ID, creator: attacker, asset: USDC_BASE_ADDRESS },
  }) as Hex[];
  const mintedData = encodeAbiParameters(parseAbiParameters('uint256, address, uint48'), [CLAIMED, attackerClaimKey, 0]);
  const fundTopics = encodeEventTopics({
    abi: ERC20_PERMIT_EIP3009_ABI,
    eventName: 'Transfer',
    args: { from: attacker, to: CANONICAL_VAULT_V33_ADDRESS },
  }) as Hex[];
  const fundData = encodeAbiParameters(parseAbiParameters('uint256'), [CLAIMED]);

  const receipts: Record<string, PaymentReceiptTxReceiptLike> = {
    [keepTx]: {
      status: 'success',
      blockNumber: BigInt(BLOCK),
      transactionHash: keepTx,
      logs: [{ address: CANONICAL_VAULT_V33_ADDRESS, topics: acceptedTopics, data: acceptedData }],
    },
    [mintTx]: {
      status: 'success',
      blockNumber: BigInt(BLOCK),
      transactionHash: mintTx,
      logs: [
        { address: USDC_BASE_ADDRESS, topics: fundTopics, data: fundData },
        { address: CANONICAL_VAULT_V33_ADDRESS, topics: mintedTopics, data: mintedData },
      ],
    },
  };

  // The vault's slip records after both transactions, so a corrected verifier that reads them sees the truth.
  const slipRecords: Record<string, readonly unknown[]> = {
    [KEEP_SLIP_ID.toString()]: [USDC_BASE_ADDRESS, KEEP_SLIP_REAL_AMOUNT, BLOCK_TS - 60, 0, attacker, attackerClaimKey, SlipStatus.ACTIVE],
    [MINT_SLIP_ID.toString()]: [USDC_BASE_ADDRESS, CLAIMED, BLOCK_TS, 0, attacker, attackerClaimKey, SlipStatus.ACTIVE],
  };

  const client: ReceiptVerificationPublicClient = {
    getTransactionReceipt: async ({ hash }) => {
      const r = receipts[hash];
      if (!r) throw new Error(`mock: unknown tx ${hash}`);
      return r;
    },
    getBlock: async () => ({ timestamp: BigInt(BLOCK_TS) }),
    readContract: async ({ functionName, args }) => {
      if (functionName === 'slips') {
        const rec = slipRecords[String(args?.[0])];
        if (rec) return rec;
      }
      throw new Error(`mock: unexpected readContract ${functionName}`);
    },
  };

  const bundleFor = (settlementType: 'keep' | 'mint', slipId: bigint, txHash: Hex): PaymentReceiptBundleV1 => ({
    version: 1,
    chainId: 8453,
    vault: 'v33',
    vaultAddress: CANONICAL_VAULT_V33_ADDRESS,
    slipId: slipId.toString(),
    txHash,
    blockNumber: BLOCK,
    blockTimestamp: BLOCK_TS,
    settlementType,
    asset: 'USDC',
    grossAmount: CLAIMED.toString(),
    feeAmount: '0',
    netAmount: CLAIMED.toString(),
    recipient: merchant,
    builderCode: 'bc_ea68lz8s',
    issuedAt: '2026-11-22T00:00:00.000Z',
  });

  // What the merchant asks: "did I receive at least 1000 USDC?"
  const merchantOptions = { expectedRecipient: merchant, expectedAsset: 'USDC', minNetAmount: CLAIMED };

  const keepResult = await verifyPaymentReceiptOnChain(client, bundleFor('keep', KEEP_SLIP_ID, keepTx), merchantOptions);
  const mintResult = await verifyPaymentReceiptOnChain(client, bundleFor('mint', MINT_SLIP_ID, mintTx), merchantOptions);

  const line = (label: string, r: typeof keepResult, realToMerchant: bigint) =>
    `${label}: valid=${r.valid} verifiedNetAmount=${r.verifiedNetAmount ?? 'none'} reason=${r.reason ?? 'none'} ` +
    `(USDC that really reached merchant ${merchant}: ${realToMerchant}; bundle claims ${CLAIMED})`;

  const report = [
    line(`keep slip ${KEEP_SLIP_ID} (real slip amount ${KEEP_SLIP_REAL_AMOUNT}, still in the vault under the payer's claim key)`, keepResult, 0n),
    line(`mint slip ${MINT_SLIP_ID} (claim key held by the payer ${attackerClaimKey})`, mintResult, 0n),
  ].join('\n');

  // Secure behaviour: both receipts are refused. At the baseline the failure message shows which one came back valid.
  expect(
    { keepValid: keepResult.valid, mintValid: mintResult.valid },
    `expected both receipts to be refused, but verification accepted at least one:\n${report}`,
  ).toEqual({ keepValid: false, mintValid: false });
});
