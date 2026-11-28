// PoC for finding F-CLIENT-210 (run sdk-mcp-2026-11-22).
// Claim: the export branch of PocketSlipVault.verifyOrExportReceipt (packages/mcp/src/pocketSlip.ts:1426-1435)
// builds csvRow and html from the bundle, then passes the whole output through redactSecretsFromToolOutput with
// allowedPublicHashFields ['txHash', 'orderDigest']. That allow-list only spares a string whose OWN field name is
// txHash or orderDigest (packages/sdk/src/policy.ts:574-579). Inside csvRow and html the 64-hex transaction hash
// is a substring, so RAW_64_HEX_RE (packages/sdk/src/policy.ts:538, applied at :545) replaces it.
// This test asserts the SECURE (correct) behaviour: the exported CSV row and the printable HTML keep the full
// transaction hash of the bundle, so the receipt can be checked against the chain.
// No network, no real key: the operator key is generated at run time and the transaction hash is a keccak of a
// label. The failure message prints only a shortened hash, never 64 hex characters in a row.
import { expect, it } from 'vitest';
import { keccak256, stringToHex, type Hex } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { PAYMENT_RECEIPT_CSV_HEADER } from '@cryptoslip/sdk';
import { PocketSlipVault } from '../../pocketSlip.js';

const short = (h: string): string => (h.length > 20 ? `${h.slice(0, 10)}...${h.slice(-8)}` : h);

it('F-CLIENT-210: an exported receipt keeps its full transaction hash in the CSV row and in the printable HTML', async () => {
  const txHash = keccak256(stringToHex('poc-F-CLIENT-210-receipt-tx')) as Hex;
  const recipient = privateKeyToAccount(generatePrivateKey()).address;

  const pocket = new PocketSlipVault({
    stateFilePath: null,
    operatorPrivateKey: generatePrivateKey(),
  });

  const out = await pocket.verifyOrExportReceipt({
    action: 'export',
    receiptInput: {
      slipId: '901',
      txHash,
      blockNumber: 28_500_010,
      blockTimestamp: 1_795_000_200,
      settlementType: 'mint',
      asset: 'USDC',
      grossAmount: '1250000',
      feeAmount: '0',
      netAmount: '1250000',
      recipient,
      merchantLabel: 'PoC Shop',
    },
    signWithOperatorKey: true,
    includeCsv: true,
    includeHtml: true,
  });

  // Sanity: the real export path ran and the bundle's own txHash field survived (it is allow-listed by name).
  expect(out.action).toBe('export');
  const bundle = out.bundle as { txHash: string };
  expect(bundle.txHash).toBe(txHash.toLowerCase());
  expect(typeof out.csvRow).toBe('string');
  expect(typeof out.html).toBe('string');

  const csvRow = out.csvRow as string;
  const html = out.html as string;
  const want = txHash.toLowerCase();

  const problems: string[] = [];

  const txCol = PAYMENT_RECEIPT_CSV_HEADER.split(',').indexOf('TxHash');
  const csvTxCell = (csvRow.split(',')[txCol] ?? '').replace(/^"|"$/g, '');
  if (csvTxCell.toLowerCase() !== want) {
    problems.push(
      `csvRow column ${txCol} (TxHash) should be ${short(want)} but reads "${short(csvTxCell)}"`,
    );
  }

  if (!html.toLowerCase().includes(want)) {
    const titleMatch = /<span class="meta-key">Transaction<\/span><span class="meta-val mono" title="([^"]*)"/.exec(html);
    problems.push(
      `html should contain the full hash ${short(want)}; its Transaction title attribute reads "${short(titleMatch?.[1] ?? '(not found)')}"`,
    );
  }

  const redactionsInCsv = (csvRow.match(/\[REDACTED_SECRET\]/g) ?? []).length;
  const redactionsInHtml = (html.match(/\[REDACTED_SECRET\]/g) ?? []).length;
  if (redactionsInCsv > 0 || redactionsInHtml > 0) {
    problems.push(
      `redaction markers found in public receipt text: csvRow=${redactionsInCsv}, html=${redactionsInHtml}`,
    );
  }

  expect(
    problems,
    `expected the exported receipt to carry its transaction hash ${short(want)}, but it was blanked`,
  ).toEqual([]);
});
