import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import type { ToolAnnotations } from '@modelcontextprotocol/sdk/types.js';
import { z } from 'zod';
import {
  redactSecretsFromToolOutput,
  type PaymentReceiptBundleV1,
  type ReceiptSettlementType,
} from '@cryptoslip/sdk';
import {
  PAYOUT_IDEMPOTENCY_KEY_PATTERN,
  PocketSlipVault,
  formatRedactedErrorMessage,
  runWithPayoutRequestContext,
  type PayoutRequestContext,
  type PocketSlipVaultConfig,
} from './pocketSlip.js';

export const CRYPTOSLIP_MCP_TOOL_NAMES = [
  'cryptoslip_status',
  'cryptoslip_pay_human',
  'cryptoslip_batch_payout',
  'cryptoslip_pay_x402_or_merchant',
  'cryptoslip_verify_or_export_receipt',
  'cryptoslip_reclaim_unclaimed',
  'cryptoslip_withdraw_referrals',
  'cryptoslip_create_claim_bounty',
  'cryptoslip_settle_claim_bounty',
  'cryptoslip_compound_referrals',
] as const;

export type CryptoSlipToolAnnotation = Required<
  Pick<ToolAnnotations, 'title' | 'readOnlyHint' | 'destructiveHint' | 'idempotentHint' | 'openWorldHint'>
>;

export const CRYPTOSLIP_MCP_TOOL_ANNOTATIONS: Record<
  (typeof CRYPTOSLIP_MCP_TOOL_NAMES)[number],
  CryptoSlipToolAnnotation
> = {
  cryptoslip_status: {
    title: 'Get PocketSlip Status',
    readOnlyHint: true,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: true,
  },
  cryptoslip_pay_human: {
    title: 'Create Human Payout Link',
    readOnlyHint: false,
    destructiveHint: true,
    idempotentHint: false,
    openWorldHint: true,
  },
  cryptoslip_batch_payout: {
    title: 'Execute Multicall3 Batch Payout',
    readOnlyHint: false,
    destructiveHint: true,
    idempotentHint: false,
    openWorldHint: true,
  },
  cryptoslip_pay_x402_or_merchant: {
    title: 'Pay HTTP 402 API or Merchant',
    readOnlyHint: false,
    destructiveHint: true,
    idempotentHint: false,
    openWorldHint: true,
  },
  cryptoslip_verify_or_export_receipt: {
    title: 'Verify or Export Payment Receipt',
    readOnlyHint: true,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: true,
  },
  cryptoslip_reclaim_unclaimed: {
    title: 'Reclaim Unclaimed Slip',
    readOnlyHint: false,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: true,
  },
  cryptoslip_withdraw_referrals: {
    title: 'Withdraw Referral Credits',
    readOnlyHint: false,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: true,
  },
  cryptoslip_create_claim_bounty: {
    title: 'Create Claim Bounty Slip',
    readOnlyHint: false,
    destructiveHint: true,
    idempotentHint: false,
    openWorldHint: true,
  },
  cryptoslip_settle_claim_bounty: {
    title: 'Settle Claim Bounty Slip',
    readOnlyHint: false,
    destructiveHint: true,
    idempotentHint: false,
    openWorldHint: true,
  },
  cryptoslip_compound_referrals: {
    title: 'Compound Referral Rewards',
    readOnlyHint: false,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: true,
  },
};

export interface CreateCryptoSlipMcpServerOptions {
  vault?: PocketSlipVault;
  vaultConfig?: PocketSlipVaultConfig;
}

function formatJsonResult(payload: unknown): {
  content: Array<{ type: 'text'; text: string }>;
} {
  return {
    content: [
      {
        type: 'text',
        text: JSON.stringify(payload, null, 2),
      },
    ],
  };
}

export function formatErrorResult(err: unknown): {
  isError: true;
  content: Array<{ type: 'text'; text: string }>;
} {
  const { message: safeMessage, txHash, txHashes, userOpHash } = formatRedactedErrorMessage(err);
  const errorCode =
    typeof err === 'object' && err !== null && 'code' in err && typeof err.code === 'string'
      ? err.code
      : err instanceof Error
        ? err.name
        : 'ERROR';
  return {
    isError: true,
    content: [
      {
        type: 'text',
        text: JSON.stringify(
          {
            ok: false,
            errorCode,
            error: safeMessage,
            ...(txHash ? { txHash } : {}),
            ...(txHashes && txHashes.length > 1 ? { txHashes } : {}),
            ...(userOpHash ? { userOpHash } : {}),
          },
          null,
          2,
        ),
      },
    ],
  };
}

const assetEnum = z.enum(['USDC', 'cbBTC', 'BTC', 'ETH', 'NARA']);

const idempotencyKeySchema = z
  .string()
  .regex(PAYOUT_IDEMPOTENCY_KEY_PATTERN)
  .optional()
  .describe(
    'Optional key of this payout (1 to 64 letters, digits, ".", "_", ":" or "-"). Calling again with the same key returns the first payout\'s links and pays nothing. Use one per intended payout, and reuse it when you retry after a timeout or an error.',
  );

/** What a payout handler needs from the MCP request: its abort signal and, when asked for, progress notifications. */
interface PayoutRequestExtra {
  signal: AbortSignal;
  _meta?: { progressToken?: string | number };
  sendNotification: (notification: {
    method: 'notifications/progress';
    params: { progressToken: string | number; progress: number; message?: string };
  }) => Promise<void>;
}

// The payout reads the request's abort signal after the mint: an answer to a cancelled request is thrown away by
// the MCP SDK, so its slips stay held in the journal and a retry gets the same links.
function payoutRequestContext(extra: PayoutRequestExtra): PayoutRequestContext {
  const progressToken = extra._meta?.progressToken;
  let progress = 0;
  return {
    signal: extra.signal,
    ...(progressToken === undefined
      ? {}
      : {
          // A client that resets its timeout on progress does not give up on a slow batch.
          onProgress: (message: string) => {
            progress += 1;
            void extra
              .sendNotification({
                method: 'notifications/progress',
                params: { progressToken, progress, message },
              })
              .catch(() => undefined);
          },
        }),
  };
}

/**
 * Creates a configured `McpServer` exposing all 7 `PocketSlip` non-custodial Base Mainnet (`8453`) tools.
 */
export function createCryptoSlipMcpServer(
  options: CreateCryptoSlipMcpServerOptions = {},
): {
  server: McpServer;
  pocketVault: PocketSlipVault;
} {
  const pocketVault = options.vault ?? new PocketSlipVault(options.vaultConfig);

  const server = new McpServer({
    name: '@cryptoslip/mcp',
    version: '1.1.0',
  });

  // 1. cryptoslip_status
  server.registerTool(
    'cryptoslip_status',
    {
      title: CRYPTOSLIP_MCP_TOOL_ANNOTATIONS.cryptoslip_status.title,
      description:
        'Returns the active PocketSlip balance, activeSlipCount, Base Mainnet v33 vault address, optional beneficiaryAddress pin, boot rotation status, BoundedAgentPolicy limits, and heldPayouts (payout slips whose links are not known to have reached you: how many, how old, the total per asset) with zero raw keys.',
      inputSchema: {},
      annotations: CRYPTOSLIP_MCP_TOOL_ANNOTATIONS.cryptoslip_status,
    },
    async () => {
      try {
        const status = await pocketVault.getStatus();
        return formatJsonResult(status);
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );

  // 2. cryptoslip_pay_human
  server.registerTool(
    'cryptoslip_pay_human',
    {
      title: CRYPTOSLIP_MCP_TOOL_ANNOTATIONS.cryptoslip_pay_human.title,
      description:
        'Creates or splits a 1-tap #startapp=slip_... payout link (or 12-character scrypt claim code) for paying a human contributor over Telegram, X DM, or SMS. After a timeout or an error, call again with the same arguments (or idempotencyKey): you get the first payout\'s link and nothing is paid twice.',
      inputSchema: {
        amount: z
          .string()
          .describe('Human decimal amount (e.g. "1.50") or atomic integer when amountIsAtomic is true'),
        amountIsAtomic: z.boolean().optional(),
        asset: assetEnum.optional(),
        noTakeBack: z
          .boolean()
          .optional()
          .describe('Set true for permanent No take-back finality (9_999_999_999); false allows 0%-fee reclaim if unclaimed'),
        mode: z.enum(['open', 'code']).optional(),
        grossUpForExitFee: z.boolean().optional(),
        note: z.string().max(120).optional(),
        recipientLabel: z.string().max(128).optional(),
        idempotencyKey: idempotencyKeySchema,
      },
      annotations: CRYPTOSLIP_MCP_TOOL_ANNOTATIONS.cryptoslip_pay_human,
    },
    async (args, extra) => {
      try {
        const res = await runWithPayoutRequestContext(payoutRequestContext(extra as PayoutRequestExtra), () =>
          pocketVault.payHuman(args),
        );
        return formatJsonResult(res);
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );

  // 3. cryptoslip_batch_payout
  server.registerTool(
    'cryptoslip_batch_payout',
    {
      title: CRYPTOSLIP_MCP_TOOL_ANNOTATIONS.cryptoslip_batch_payout.title,
      description:
        'Executes a 1-tx Multicall3 batch payout (1..500 slips) on Base Mainnet with Builder Code bc_ea68lz8s and returns JSON or CSV # links. After a timeout or an error, call again with the same arguments (or idempotencyKey): you get the first payout\'s links and nothing is paid twice.',
      inputSchema: {
        items: z
          .array(
            z.object({
              amount: z.string(),
              amountIsAtomic: z.boolean().optional(),
              asset: assetEnum.optional(),
              noTakeBack: z.boolean().optional(),
              grossUpForExitFee: z.boolean().optional(),
              mode: z.enum(['open', 'code']).optional(),
              note: z.string().max(120).optional(),
              recipientRef: z.string().max(128).optional(),
            }),
          )
          .min(1)
          .max(500),
        format: z.enum(['json', 'csv', 'both']).optional(),
        idempotencyKey: idempotencyKeySchema,
      },
      annotations: CRYPTOSLIP_MCP_TOOL_ANNOTATIONS.cryptoslip_batch_payout,
    },
    async (args, extra) => {
      try {
        const res = await runWithPayoutRequestContext(payoutRequestContext(extra as PayoutRequestExtra), () =>
          pocketVault.batchPayout(args),
        );
        return formatJsonResult(res);
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );

  // 4. cryptoslip_pay_x402_or_merchant
  server.registerTool(
    'cryptoslip_pay_x402_or_merchant',
    {
      title: CRYPTOSLIP_MCP_TOOL_ANNOTATIONS.cryptoslip_pay_x402_or_merchant.title,
      description:
        'Pays an HTTP 402 API endpoint or merchant wallet from the active PocketSlip via splitAndPay with BoundedAgentPolicy, SlipMutex, and $0.10 remainder guard.',
      inputSchema: {
        recipient: z
          .string()
          .describe('0x Base wallet address, #startapp=pos_<address>, or #startapp=pay_<address> URL'),
        amount: z.string().describe('Amount to pay (decimal string unless amountIsAtomic is true)'),
        amountIsAtomic: z.boolean().optional(),
        endpointUrl: z
          .string()
          .optional()
          .describe('Optional HTTPS endpoint URL validated against policy allowedDomains'),
        allowFullCashOnDust: z.boolean().optional(),
      },
      annotations: CRYPTOSLIP_MCP_TOOL_ANNOTATIONS.cryptoslip_pay_x402_or_merchant,
    },
    async (args) => {
      try {
        const res = await pocketVault.payMerchantOrX402(args);
        return formatJsonResult(res);
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );

  // 5. cryptoslip_verify_or_export_receipt
  server.registerTool(
    'cryptoslip_verify_or_export_receipt',
    {
      title: CRYPTOSLIP_MCP_TOOL_ANNOTATIONS.cryptoslip_verify_or_export_receipt.title,
      description:
        'Verifies a PaymentReceiptBundleV1 on Base Mainnet or exports a signed JSON/CSV/HTML payment receipt.',
      inputSchema: {
        action: z.enum(['verify', 'export']),
        bundleJson: z
          .string()
          .optional()
          .describe('Serialized PaymentReceiptBundleV1 JSON when action is "verify"'),
        expectedRecipient: z.string().optional(),
        minNetAmountAtomic: z.string().optional(),
        slipId: z.string().optional(),
        txHash: z.string().optional(),
        blockNumber: z.number().int().nonnegative().optional(),
        blockTimestamp: z.number().int().nonnegative().optional(),
        settlementType: z
          .enum([
            'mint',
            'claim',
            'keep',
            'split_pay',
            'combine_pay',
            'swap_pay',
            'direct_transfer',
          ])
          .optional(),
        asset: assetEnum.optional(),
        grossAmount: z.string().optional(),
        feeAmount: z.string().optional(),
        netAmount: z.string().optional(),
        recipient: z.string().optional(),
        merchantLabel: z.string().optional(),
        orderId: z.string().optional(),
        signWithOperatorKey: z.boolean().optional(),
        includeCsv: z.boolean().optional(),
        includeHtml: z.boolean().optional(),
      },
      annotations: CRYPTOSLIP_MCP_TOOL_ANNOTATIONS.cryptoslip_verify_or_export_receipt,
    },
    async (args) => {
      try {
        if (args.action === 'verify') {
          if (!args.bundleJson) {
            throw new Error('bundleJson is required when action is "verify".');
          }
          const bundle = JSON.parse(args.bundleJson) as PaymentReceiptBundleV1;
          const res = await pocketVault.verifyOrExportReceipt({
            action: 'verify',
            bundle,
            options: {
              ...(args.expectedRecipient ? { expectedRecipient: args.expectedRecipient } : {}),
              ...(args.minNetAmountAtomic
                ? { minNetAmount: BigInt(args.minNetAmountAtomic) }
                : {}),
            },
          });
          return formatJsonResult(res);
        }

        if (
          !args.slipId ||
          !args.txHash ||
          args.blockNumber === undefined ||
          args.blockTimestamp === undefined ||
          !args.settlementType ||
          !args.asset ||
          !args.grossAmount ||
          !args.netAmount ||
          !args.recipient
        ) {
          throw new Error(
            'slipId, txHash, blockNumber, blockTimestamp, settlementType, asset, grossAmount, netAmount, and recipient are required when action is "export".',
          );
        }

        const res = await pocketVault.verifyOrExportReceipt({
          action: 'export',
          receiptInput: {
            slipId: args.slipId,
            txHash: args.txHash,
            blockNumber: args.blockNumber,
            blockTimestamp: args.blockTimestamp,
            settlementType: args.settlementType as ReceiptSettlementType,
            asset: args.asset,
            grossAmount: args.grossAmount,
            ...(args.feeAmount ? { feeAmount: args.feeAmount } : {}),
            netAmount: args.netAmount,
            recipient: args.recipient,
            ...(args.merchantLabel ? { merchantLabel: args.merchantLabel } : {}),
            ...(args.orderId ? { orderId: args.orderId } : {}),
          },
          signWithOperatorKey: args.signWithOperatorKey,
          includeCsv: args.includeCsv,
          includeHtml: args.includeHtml,
        });
        return formatJsonResult(res);
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );

  // 6. cryptoslip_reclaim_unclaimed
  server.registerTool(
    'cryptoslip_reclaim_unclaimed',
    {
      title: CRYPTOSLIP_MCP_TOOL_ANNOTATIONS.cryptoslip_reclaim_unclaimed.title,
      description:
        'Scans or executes a 0%-fee refundSlipDirect on Base Mainnet to recover unclaimed revocable (cancelLockedUntil == 0) DM slips, including held payout slips whose ids were never tracked.',
      inputSchema: {
        slipId: z.string().optional().describe('Specific slipId to reclaim; omit to scan recent slips'),
        scanOnly: z.boolean().optional().describe('When true, lists reclaimable slips without submitting a transaction'),
        minAgeSeconds: z.number().int().nonnegative().optional(),
        to: z
          .string()
          .optional()
          .describe('Optional safe destination wallet address (pinned to CRYPTOSLIP_BENEFICIARY_ADDRESS when set)'),
      },
      annotations: CRYPTOSLIP_MCP_TOOL_ANNOTATIONS.cryptoslip_reclaim_unclaimed,
    },
    async (args) => {
      try {
        const res = await pocketVault.reclaimUnclaimed(args);
        return formatJsonResult(res);
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );

  // 7. cryptoslip_withdraw_referrals
  server.registerTool(
    'cryptoslip_withdraw_referrals',
    {
      title: CRYPTOSLIP_MCP_TOOL_ANNOTATIONS.cryptoslip_withdraw_referrals.title,
      description:
        'Withdraws accumulated 0.25% (50/50 share) lifetime referralCredits across USDC, cbBTC, ETH, and NARA on Base Mainnet.',
      inputSchema: {
        to: z
          .string()
          .optional()
          .describe('Optional safe destination Base wallet address (pinned to CRYPTOSLIP_BENEFICIARY_ADDRESS when set)'),
        assets: z.array(assetEnum).optional(),
      },
      annotations: CRYPTOSLIP_MCP_TOOL_ANNOTATIONS.cryptoslip_withdraw_referrals,
    },
    async (args) => {
      try {
        const res = await pocketVault.withdrawReferrals(args);
        return formatJsonResult(res);
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );

  // 8. cryptoslip_create_claim_bounty
  server.registerTool(
    'cryptoslip_create_claim_bounty',
    {
      title: CRYPTOSLIP_MCP_TOOL_ANNOTATIONS.cryptoslip_create_claim_bounty.title,
      description:
        'Creates a revocable claim bounty slip on Base Mainnet and returns only a public ?slipId=<id>&vault=<v> verification URL while holding the claim secret locally until settlement or 0%-fee reclaim.',
      inputSchema: {
        amount: z
          .string()
          .describe('Human decimal amount (e.g. "1.50") or atomic integer when amountIsAtomic is true'),
        amountIsAtomic: z.boolean().optional(),
        asset: assetEnum.optional(),
        taskRef: z.string().max(128).optional().describe('Optional contributor or task identifier'),
        note: z.string().max(120).optional().describe('Optional short human-readable task memo'),
        reviewByUnix: z
          .number()
          .int()
          .nonnegative()
          .optional()
          .describe('Optional target UNIX timestamp (seconds) after which unclaimed bounties can be reclaimed at 0% fee'),
        idempotencyKey: idempotencyKeySchema,
      },
      annotations: CRYPTOSLIP_MCP_TOOL_ANNOTATIONS.cryptoslip_create_claim_bounty,
    },
    async (args, extra) => {
      try {
        const res = await runWithPayoutRequestContext(payoutRequestContext(extra as PayoutRequestExtra), () =>
          pocketVault.createClaimBounty(args),
        );
        return formatJsonResult(res);
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );

  // 9. cryptoslip_settle_claim_bounty
  server.registerTool(
    'cryptoslip_settle_claim_bounty',
    {
      title: CRYPTOSLIP_MCP_TOOL_ANNOTATIONS.cryptoslip_settle_claim_bounty.title,
      description:
        'Settles a locally held claim bounty directly to a verified contributor 0x address (keeping the # secret off LLM output), releases the private DM link when explicitly requested, or reclaims it at 0% fee.',
      inputSchema: {
        slipId: z.string().describe('Slip ID (e.g. "42" or "v33:42") of an open local claim bounty'),
        action: z
          .enum(['pay_address', 'release_link', 'reclaim'])
          .optional()
          .describe('Default pay_address pays contributor directly without exposing # secrets; release_link returns the private DM link; reclaim recovers funds at 0% fee'),
        recipientAddress: z
          .string()
          .optional()
          .describe('Contributor Base 0x address required when action is pay_address'),
        to: z
          .string()
          .optional()
          .describe('Optional reclaim destination (pinned to CRYPTOSLIP_BENEFICIARY_ADDRESS when set)'),
      },
      annotations: CRYPTOSLIP_MCP_TOOL_ANNOTATIONS.cryptoslip_settle_claim_bounty,
    },
    async (args) => {
      try {
        const res = await pocketVault.settleClaimBounty(args);
        return formatJsonResult(res);
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );

  // 10. cryptoslip_compound_referrals
  server.registerTool(
    'cryptoslip_compound_referrals',
    {
      title: CRYPTOSLIP_MCP_TOOL_ANNOTATIONS.cryptoslip_compound_referrals.title,
      description:
        'Converts accumulated 0.25% referral credits directly into active tracked PocketSlip budget(s) at 0% fee via claimReferralAsSlip without leaving CryptoSLIP.',
      inputSchema: {
        assets: z.array(assetEnum).optional(),
      },
      annotations: CRYPTOSLIP_MCP_TOOL_ANNOTATIONS.cryptoslip_compound_referrals,
    },
    async (args) => {
      try {
        const res = await pocketVault.compoundReferrals(args);
        return formatJsonResult(res);
      } catch (err) {
        return formatErrorResult(err);
      }
    },
  );

  return { server, pocketVault };
}

/**
 * Starts the `@cryptoslip/mcp` server over stdio and triggers eager `V-01` `bootAndRotate()`
 * when `CRYPTOSLIP_URL` or `CRYPTOSLIP_PARTNER_SLIP` is configured so startup keys/referrals settle in `<1s`.
 */
export async function startCryptoSlipStdioServer(
  options: CreateCryptoSlipMcpServerOptions = {},
): Promise<{
  server: McpServer;
  pocketVault: PocketSlipVault;
  transport: StdioServerTransport;
}> {
  const { server, pocketVault } = createCryptoSlipMcpServer(options);

  // Tell the operator where the pocket's keys are kept (the path was made absolute once, at start). Never a key.
  const stateLine = pocketVault.stateFilePath
    ? `State file: ${pocketVault.stateFilePath}`
    : 'State file: none (no disk). Keys survive a restart only through CRYPTOSLIP_OPERATOR_KEY; without it, steps that cannot be undone are refused (KEY_PERSISTENCE_REQUIRED).';
  process.stderr.write(`[@cryptoslip/mcp] ${redactSecretsFromToolOutput(stateLine)}\n`);

  if (
    options.vaultConfig?.slipUrl ||
    process.env.CRYPTOSLIP_URL ||
    options.vaultConfig?.partnerSlipUrl ||
    process.env.CRYPTOSLIP_PARTNER_SLIP
  ) {
    // Eager V-01 boot rotation; errors log safely to stderr without exposing raw secrets
    try {
      await pocketVault.bootAndRotate();
    } catch (err) {
      // A state file that exists but cannot be read may hold the only copy of a key: stop, so nothing replaces it.
      if (typeof err === 'object' && err !== null && 'code' in err && err.code === 'STATE_FILE_UNREADABLE') {
        throw err;
      }
      const { message: safeMsg } = formatRedactedErrorMessage(err);
      process.stderr.write(`[@cryptoslip/mcp] Boot rotation warning: ${safeMsg}\n`);
    }
  }

  const transport = new StdioServerTransport();
  await server.connect(transport);
  return { server, pocketVault, transport };
}
