import { AsyncLocalStorage } from 'node:async_hooks';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import {
  bytesToBigInt,
  bytesToHex,
  createPublicClient,
  formatUnits,
  getAddress,
  http,
  isAddress,
  keccak256,
  parseUnits,
  stringToHex,
  type Address,
  type Hex,
  type WalletClient,
} from 'viem';
import { base } from 'viem/chains';
import { privateKeyToAccount } from 'viem/accounts';
import {
  BatchPayoutIncompleteError,
  BoundedAgentPolicy,
  CANONICAL_VAULT_V33_ADDRESS,
  CIRCLE_TOKEN_PAYMASTER_V08_ADDRESS,
  CRYPTO_SLIP_VAULT_V32_ABI,
  ERC20_PERMIT_EIP3009_ABI,
  ISSUE_VAULT,
  MAX_COMBINE_SLIPS,
  MIN_CIRCLE_PAYMASTER_USDC_UNITS,
  NARA_LIQUIDITY_HOOK_V5_ADDRESS,
  SlipMutex,
  SlipStatus,
  USDC_BASE_ADDRESS,
  assertSafeDestination,
  assertStrictEip55Address,
  bindPartnerReferrer,
  claimReferralAsSlip,
  claimSlip,
  combineSlips,
  createPolicyGuardedSigner,
  createSignedPaymentReceipt,
  createSlipSignerFromKey,
  decimalsForAsset,
  encodeSlipUrl,
  estimateUsdMicro,
  executeBatchPayoutSlips,
  exportMintedSlipsCsv,
  findActiveSlipByClaimSigner,
  formatReceiptCsvRow,
  fromViemWalletClient,
  grossUpForExactNet,
  keepSlip,
  minSlipAmount,
  normalizeSdkAsset,
  parsePopupCheckoutUrl,
  parseSlipUrl,
  parseWatchOnlyPosUrl,
  readOnChainSlip,
  redactSecretsFromToolOutput,
  refundSlipDirect,
  renderPrintableReceiptHtml,
  scanPocketSlipsFromChain,
  scanReclaimableSlips,
  splitAndPay,
  vaultAddress,
  verifyPaymentReceiptOnChain,
  withdrawReferralCredits,
  type AnyAssetSymbol,
  type BaseCompatiblePublicClient,
  type BaseCompatibleWalletClient,
  type BatchPayoutExecutionResult,
  type BoundedAgentPolicyConfig,
  type CreateSignedPaymentReceiptInput,
  type EvaluateSpendInput,
  type MintedPayoutSlipRecord,
  type PaymentReceiptBundleV1,
  type PayoutSlipItemInput,
  type PolicySnapshot,
  type PolicySpendLedgerStore,
  type PreparedBatchPayout,
  type ReceiptVerificationPublicClient,
  type SdkAssetSymbol,
  type SerializedSpendRecord,
  type SharedTransportExecutionOptions,
  type VaultTag,
  type VerifyPaymentReceiptOptions,
} from '@cryptoslip/sdk';

const SECP256K1_ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

export class PocketSlipError extends Error {
  readonly code?: string;
  readonly txHash?: Hex;
  readonly txHashes?: readonly Hex[];
  readonly userOpHash?: Hex;
  constructor(
    message: string,
    code?: string,
    meta?: { txHash?: Hex; txHashes?: readonly Hex[]; userOpHash?: Hex },
  ) {
    super(message);
    this.name = 'PocketSlipError';
    if (code) this.code = code;
    if (meta?.txHash) {
      Object.defineProperty(this, 'txHash', { value: meta.txHash, enumerable: false, configurable: true });
    }
    if (meta?.txHashes && meta.txHashes.length > 0) {
      Object.defineProperty(this, 'txHashes', { value: [...meta.txHashes], enumerable: false, configurable: true });
    }
    if (meta?.userOpHash) {
      Object.defineProperty(this, 'userOpHash', { value: meta.userOpHash, enumerable: false, configurable: true });
    }
  }
}

const PUBLIC_HEX_64_TOKEN_RE = /(?<![0-9a-fA-F])(?:0x)?[0-9a-fA-F]{64}(?![0-9a-fA-F])/g;

/**
 * Extracts exact 64-hex tokens from caller-supplied public strings (e.g. receipt orderId,
 * merchantLabel, batch note/recipientRef) or already-verified public receipt/tx digests.
 * Callers MUST NEVER pass values read from the state file, environment variables, or key derivation.
 */
export function extractCallerPublicHexTokens(
  values: ReadonlyArray<string | undefined | null>,
): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const v of values) {
    if (typeof v !== 'string') continue;
    for (const m of v.matchAll(PUBLIC_HEX_64_TOKEN_RE)) {
      const norm = m[0].replace(/^0x/i, '').toLowerCase();
      if (!seen.has(norm)) {
        seen.add(norm);
        out.push(m[0]);
      }
    }
  }
  return out;
}

/**
 * Extracts public on-chain / transport 64-hex hashes (`txHash`, `txHashes`, `userOpHash`,
 * receipt `transactionHash`, `completedBatches[].txHash`, viem tx `hash`) from an Error chain.
 * Never reads private keys, claim keys, prepared slips, state files, or environment variables.
 */
export function extractErrorPublicHashes(err: unknown): {
  publicHexValues: string[];
  txHash?: Hex;
  txHashes?: Hex[];
  userOpHash?: Hex;
} {
  const found: string[] = [];
  const seen = new Set<string>();
  const txHashesList: Hex[] = [];
  const seenTx = new Set<string>();
  let firstTxHash: Hex | undefined;
  let firstUserOpHash: Hex | undefined;

  const addHex = (val: unknown, kind: 'tx' | 'userOp' | 'any'): void => {
    if (typeof val !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(val)) return;
    const lower = val.toLowerCase() as Hex;
    if (!seen.has(lower)) {
      seen.add(lower);
      found.push(lower);
    }
    if (kind === 'tx' && !seenTx.has(lower)) {
      seenTx.add(lower);
      txHashesList.push(lower);
      if (!firstTxHash) firstTxHash = lower;
    } else if (kind === 'userOp' && !firstUserOpHash) {
      firstUserOpHash = lower;
    }
  };

  let cur: unknown = err;
  const visited = new Set<unknown>();
  for (let depth = 0; depth < 5 && cur && typeof cur === 'object' && !visited.has(cur); depth++) {
    visited.add(cur);
    const rec = cur as Record<string, unknown>;
    addHex(rec.txHash, 'tx');
    addHex(rec.transactionHash, 'tx');
    addHex(rec.userOpHash, 'userOp');
    if (
      typeof rec.hash === 'string' &&
      cur instanceof Error &&
      /Transaction|Receipt|Timeout|Revert/i.test(`${cur.name} ${cur.message}`)
    ) {
      addHex(rec.hash, 'tx');
    }
    if (Array.isArray(rec.txHashes)) {
      for (const h of rec.txHashes) addHex(h, 'tx');
    }
    if (rec.receipt && typeof rec.receipt === 'object') {
      addHex((rec.receipt as Record<string, unknown>).transactionHash, 'tx');
    }
    if (Array.isArray(rec.receipts)) {
      for (const r of rec.receipts) {
        if (r && typeof r === 'object') addHex((r as Record<string, unknown>).transactionHash, 'tx');
      }
    }
    if (Array.isArray(rec.completedBatches)) {
      for (const b of rec.completedBatches) {
        if (b && typeof b === 'object') addHex((b as Record<string, unknown>).txHash, 'tx');
      }
    }
    // Known viem / SDK transport error messages that embed a txHash only in Error.message (no property):
    if (cur instanceof Error && typeof cur.message === 'string') {
      for (const m of cur.message.matchAll(
        /Timed out while waiting for transaction with hash "(0x[0-9a-fA-F]{64})" to be confirmed\./g,
      )) {
        addHex(m[1], 'tx');
      }
      for (const m of cur.message.matchAll(
        /(?:Batch transaction|Cannot parse minted slips from reverted transaction) (0x[0-9a-fA-F]{64})(?: reverted on Base)?\./g,
      )) {
        addHex(m[1], 'tx');
      }
    }
    cur = rec.cause;
  }

  return {
    publicHexValues: found,
    ...(firstTxHash ? { txHash: firstTxHash } : {}),
    ...(txHashesList.length > 0 ? { txHashes: txHashesList } : {}),
    ...(firstUserOpHash ? { userOpHash: firstUserOpHash } : {}),
  };
}

/**
 * Formats an error message for MCP responses and stderr lines: keeps public transport/chain hashes
 * (`txHash`, `txHashes`, `userOpHash`) visible and appends missing ones while still scrubbing every
 * private key, claim code, salt, or link form.
 */
export function formatRedactedErrorMessage(err: unknown): {
  message: string;
  txHash?: Hex;
  txHashes?: Hex[];
  userOpHash?: Hex;
} {
  const { publicHexValues, txHash, txHashes, userOpHash } = extractErrorPublicHashes(err);
  let rawMessage = err instanceof Error ? err.message : String(err);
  if (userOpHash && !rawMessage.toLowerCase().includes(userOpHash)) {
    rawMessage = `${rawMessage} (userOpHash: ${userOpHash})`;
  }
  if (txHashes && txHashes.length > 1) {
    const missing = txHashes.filter((h) => !rawMessage.toLowerCase().includes(h));
    if (missing.length > 0) {
      rawMessage = `${rawMessage} (txHashes: ${missing.join(', ')})`;
    }
  } else if (txHash && !rawMessage.toLowerCase().includes(txHash)) {
    rawMessage = `${rawMessage} (txHash: ${txHash})`;
  }
  const message = redactSecretsFromToolOutput(
    rawMessage,
    publicHexValues.length > 0 ? { publicHexValues } : undefined,
  );
  return {
    message,
    ...(txHash ? { txHash } : {}),
    ...(txHashes && txHashes.length > 0 ? { txHashes } : {}),
    ...(userOpHash ? { userOpHash } : {}),
  };
}

export interface PocketSlipPendingTransition {
  kind: 'keep' | 'split';
  vault: VaultTag;
  parentSlipId: string;
  asset: SdkAssetSymbol;
  candidatePrivateKey: Hex;
  candidateSigner: Address;
  expectedChangeUnits?: string;
  recordedAt: string;
}

/** The two payout tools whose slips are journaled in `pendingMints`. */
export type PocketSlipPayoutTool = 'cryptoslip_pay_human' | 'cryptoslip_batch_payout';

/**
 * One payout slip in the mint journal (`pendingMints` of the state file). It is written before the transaction that
 * mints the slip is sent, and it holds the slip's secret (claim key, or code and salt), so the slip can always be
 * claimed or taken back. `held`: sent or possibly sent, and its link is not known to have reached the client.
 * `returned`: the link was handed back while the request was still open.
 */
export interface PocketSlipPendingMint {
  tool: PocketSlipPayoutTool;
  /** Random id shared by every slip of one payout call. */
  batchId: string;
  /** `key:<idempotencyKey>` or `args:<hash of the tool name and its normalised arguments>`. */
  intentKey: string;
  /** Hash of the tool name and its normalised arguments (the same for an explicit key, to detect a reused key). */
  argsHash: Hex;
  explicitIntentKey: boolean;
  state: 'held' | 'returned';
  recordedAt: string;
  returnedAt?: string;
  index: number;
  vault: VaultTag;
  asset: SdkAssetSymbol;
  /** Gross amount minted, in raw units of `asset`. */
  amountUnits: string;
  netClaimUnits: string;
  humanAmount: number;
  mode: 'open' | 'code';
  /** `0` (revocable) or `9999999999` (No take-back). */
  cancelLockedUntil: string;
  creator: Address;
  claimSigner: Address;
  claimPrivateKey?: Hex;
  claimCode?: string;
  codeSalt?: string;
  note?: string;
  recipientRef?: string;
  merchantLabel?: string;
  /** Unix seconds after which the signed authorisation can no longer land (absent when the executor did not say). */
  validBefore?: string;
  slipId?: string;
  txHash?: Hex;
  blockNumber?: number;
  splitTxHash?: Hex;
  /** The links as the executor built them, once the slip id is known. */
  url?: string;
  sovereignUrl?: string;
  payload?: string;
  telegramUrl?: string | null;
  /**
   * Set when a chain scan after the deadline found no slip for this entry. The entry then no longer blocks a new
   * payout with the same intent, but it keeps its secret for 30 days: a node that lies or lags must not be able to
   * make the server throw a key away.
   */
  notFoundAt?: string;
}

export const UTXO_CONSOLIDATION_THRESHOLD = 8;

const ONE_DAY_MS = 86_400_000;
const hardenedWindowsAclPaths = new Set<string>();

export function resetHardenedAclCacheForTests(): void {
  hardenedWindowsAclPaths.clear();
}

export function resolveWindowsPrincipal(env: NodeJS.ProcessEnv = process.env): string {
  let username = '';
  try {
    username = os.userInfo().username || '';
  } catch {
    username = '';
  }
  username = (username || env.USERNAME || '').trim();
  const domain = (env.USERDOMAIN || '').trim();
  const raw = domain && username && !username.includes('\\') ? `${domain}\\${username}` : username;
  return Array.from(raw)
    .filter((ch) => {
      const code = ch.charCodeAt(0);
      return code >= 0x20 && code !== 0x7f;
    })
    .join('')
    .trim();
}

/**
 * Hardens state directory / file ACLs on Windows once per process using `icacls`
 * (`/inheritance:r /grant:r`) so subdirectories and `.tmp`/`.lock` files inherit owner-only
 * access without re-spawning `icacls` on hot writes. Falls back gracefully on error.
 */
export function hardenStatePermissionsOnce(
  targetPath: string,
  isDirectory: boolean,
  opts?: {
    platform?: NodeJS.Platform;
    runner?: (file: string, args: readonly string[]) => void;
    principal?: string;
  },
): boolean {
  const platform = opts?.platform ?? process.platform;
  if (platform !== 'win32') return false;
  const resolved = path.resolve(targetPath);
  const cacheKey = `${isDirectory ? 'd' : 'f'}:${resolved.toLowerCase()}`;
  if (hardenedWindowsAclPaths.has(cacheKey)) return false;
  hardenedWindowsAclPaths.add(cacheKey);

  const principal = (opts?.principal ?? resolveWindowsPrincipal()).trim();
  if (!principal) return false;
  const grantArg = isDirectory ? `${principal}:(OI)(CI)F` : `${principal}:(F)`;
  const args = [resolved, '/inheritance:r', '/grant:r', grantArg];
  try {
    if (opts?.runner) {
      opts.runner('icacls', args);
    } else {
      execFileSync('icacls', args, {
        windowsHide: true,
        timeout: 3_000,
        stdio: ['ignore', 'ignore', 'pipe'],
      });
    }
    return true;
  } catch (err) {
    const reason = redactSecretsFromToolOutput(
      err instanceof Error ? err.message : String(err),
    );
    process.stderr.write(
      `[@cryptoslip/mcp] Windows ACL warning for ${redactSecretsFromToolOutput(resolved)}: ${reason}\n`,
    );
    return false;
  }
}

export interface PocketSlipTrackedSlip {
  slipId: string;
  vault: VaultTag;
  asset: SdkAssetSymbol;
  amountUnits: string;
  claimPrivateKey: Hex;
  claimSigner: Address;
}

export interface PocketSlipPendingBounty {
  bountyId: string;
  slipId: string;
  vault: VaultTag;
  asset: SdkAssetSymbol;
  amountUnits: string;
  claimPrivateKey: Hex;
  claimSigner: Address;
  url: string;
  sovereignUrl: string;
  taskRef?: string;
  reviewByUnix?: number;
  idempotencyKey?: string;
  createdAt: string;
  status: 'open' | 'settled' | 'reclaimed';
  txHash?: Hex;
  splitTxHash?: Hex;
  settledTo?: Address;
  settlementTxHash?: Hex;
  settledAt?: string;
}

function isPendingBountyShape(value: unknown): value is PocketSlipPendingBounty {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const b = value as Record<string, unknown>;
  return (
    typeof b.bountyId === 'string' &&
    typeof b.slipId === 'string' &&
    typeof b.vault === 'string' &&
    typeof b.asset === 'string' &&
    typeof b.amountUnits === 'string' &&
    /^\d{1,78}$/.test(b.amountUnits) &&
    typeof b.claimPrivateKey === 'string' &&
    /^0x[0-9a-fA-F]{64}$/.test(b.claimPrivateKey) &&
    typeof b.claimSigner === 'string' &&
    isAddress(b.claimSigner) &&
    typeof b.url === 'string' &&
    typeof b.sovereignUrl === 'string' &&
    typeof b.createdAt === 'string' &&
    (b.status === 'open' || b.status === 'settled' || b.status === 'reclaimed')
  );
}

export interface PocketSlipPersistedState {
  version: 1;
  originalLineageHash: Hex;
  activeSlipId: string | null;
  vault: VaultTag;
  asset: SdkAssetSymbol;
  activeClaimPrivateKey?: Hex;
  activeClaimSigner?: Address;
  pendingTransition?: PocketSlipPendingTransition;
  operatorPrivateKey: Hex;
  operatorAddress: Address;
  bootRotated: boolean;
  bootRotationTxHash?: Hex;
  partnerReferrer?: Address;
  partnerSlipBoundAt?: string;
  updatedAt: string;
  createdRevocableSlipIds: string[];
  /** The payout mint journal. Absent in files written before it existed, and whenever it is empty. */
  pendingMints?: PocketSlipPendingMint[];
  /** Locally held claim bounties whose secret stays strictly off LLM outputs until explicit settlement. */
  pendingBounties?: PocketSlipPendingBounty[];
  /** Rolling 24h BoundedAgentPolicy spend history shared across concurrent MCP processes under `.lock`. */
  policySpends?: SerializedSpendRecord[];
  /** Active owned UTXO slips tracked for automatic consolidation (`>= 8` slips). */
  trackedSlips?: PocketSlipTrackedSlip[];
}

/** What `cryptoslip_status` says about payout slips whose links are not known to have reached the client. */
export interface HeldPayoutsSummary {
  batches: number;
  slips: number;
  oldestRecordedAt: string | null;
  oldestAgeSeconds: number | null;
  /** Gross raw units per asset. */
  totalUnitsByAsset: Partial<Record<SdkAssetSymbol, string>>;
  /**
   * Payout slips that a chain scan did not find after their deadline. They are not counted above: they no longer
   * block a new payout. Their keys stay in the state file for 30 days, in case the node was wrong.
   */
  notFoundSlips: number;
}

/**
 * Set by the MCP server around a payout tool call (`runWithPayoutRequestContext`). The payout reads the request's
 * abort signal after the mint, to know whether its links can still reach the client, and reports progress.
 */
export interface PayoutRequestContext {
  signal?: AbortSignal;
  /** Called with short progress messages. They never hold a key, a code or a link. */
  onProgress?: (message: string) => void;
}

// A context, not an argument: the payout methods keep their one-argument shape, so a wrapper around them (an
// integrator's, or a test's) cannot drop the signal.
const payoutRequestStore = new AsyncLocalStorage<PayoutRequestContext>();

/** Runs `fn` with `context` as the payout request context of every payout it starts. */
export function runWithPayoutRequestContext<T>(context: PayoutRequestContext, fn: () => Promise<T>): Promise<T> {
  return payoutRequestStore.run(context, fn);
}

/** Letters, digits, `.`, `_`, `:` and `-`, 1 to 64 characters. */
export const PAYOUT_IDEMPOTENCY_KEY_PATTERN = /^[A-Za-z0-9._:-]{1,64}$/;

// A signed authorisation can land up to its validBefore; this margin covers the gap between this clock and Base's.
const PAYOUT_LANDING_MARGIN_MS = 120_000;
// Returned batches keep their keys this long, with or without an explicit idempotencyKey: the answer can still be lost
// between the handler and the client. Only an explicit key replays them.
const RETURNED_PAYOUT_TTL_MS = 24 * 60 * 60 * 1000;
// Entries whose slips a chain scan did not find after their deadline keep their keys this long.
const NOT_FOUND_PAYOUT_TTL_MS = 30 * 24 * 60 * 60 * 1000;
// The lock file beside the state file. A lock older than this is taken to belong to a process that stopped.
const STATE_LOCK_STALE_MS = 30_000;
// A write waits for another process's lock this long (tries times pause), then fails with STATE_FILE_BUSY.
const STATE_LOCK_PAUSE_MS = 25;
const STATE_LOCK_TRIES = 120;
// When the executor gave no validBefore, assume the SDK default permit lifetime (one hour).
const DEFAULT_PAYOUT_PERMIT_TTL_MS = 3_600_000;
// The chain scan by claim signer looks at slips created up to this long before the journal entry.
const PAYOUT_SCAN_CLOCK_SKEW_SEC = 900;
const PAYOUT_SCAN_MAX_SLIPS = 50_000;
const PAYOUT_SCAN_CHUNK = 25;

interface PayoutIntent {
  key: string;
  argsHash: Hex;
  explicit: boolean;
}

interface PayoutIntentItem {
  asset: SdkAssetSymbol;
  amountUnits: bigint;
  mode: 'open' | 'code';
  recipientRef?: string;
  note?: string;
  noTakeBack: boolean;
}

/**
 * The intent of a payout call: the caller's idempotencyKey, or else a hash of the tool name and, for each item in
 * order, the asset, the amount, the mode, the recipient reference, the note and the take-back setting.
 */
function payoutIntentFor(
  tool: PocketSlipPayoutTool,
  items: readonly PayoutIntentItem[],
  idempotencyKey: string | undefined,
): PayoutIntent {
  const argsHash = keccak256(
    stringToHex(
      JSON.stringify({
        tool,
        items: items.map((item) => [
          item.asset,
          item.amountUnits.toString(),
          item.mode,
          item.recipientRef ?? null,
          item.note ?? null,
          item.noTakeBack,
        ]),
      }),
    ),
  );
  if (idempotencyKey === undefined) {
    return { key: `args:${argsHash}`, argsHash, explicit: false };
  }
  if (typeof idempotencyKey !== 'string' || !PAYOUT_IDEMPOTENCY_KEY_PATTERN.test(idempotencyKey)) {
    // The value is not echoed: it is the caller's text, and it failed the check.
    throw new PocketSlipError(
      'INVALID_IDEMPOTENCY_KEY: idempotencyKey must be 1 to 64 characters of letters, digits, ".", "_", ":" and "-". Nothing was sent.',
      'INVALID_IDEMPOTENCY_KEY',
    );
  }
  return { key: `key:${idempotencyKey}`, argsHash, explicit: true };
}

function nowIso(): string {
  return new Date(Date.now()).toISOString();
}

function isPayoutIncomplete(err: unknown): err is BatchPayoutIncompleteError {
  return (
    err instanceof BatchPayoutIncompleteError ||
    (err instanceof Error && err.name === 'BatchPayoutIncompleteError' && 'prepared' in err)
  );
}

function pendingMintFromPrepared(
  base: Pick<PocketSlipPendingMint, 'tool' | 'batchId' | 'intentKey' | 'argsHash' | 'explicitIntentKey' | 'recordedAt'>,
  slip: PreparedBatchPayout['slips'][number],
  splitTxHash: Hex | undefined,
): PocketSlipPendingMint {
  return {
    ...base,
    state: 'held',
    index: slip.index,
    vault: slip.vault,
    asset: slip.asset,
    amountUnits: slip.grossAmountUnits.toString(),
    netClaimUnits: slip.guaranteedNetClaimUnits.toString(),
    humanAmount: slip.humanAmount,
    mode: slip.mode,
    cancelLockedUntil: slip.cancelLockedUntil.toString(),
    creator: slip.creator,
    claimSigner: slip.claimSigner,
    ...(slip.claimPrivateKey ? { claimPrivateKey: slip.claimPrivateKey } : {}),
    ...(slip.claimCode ? { claimCode: slip.claimCode } : {}),
    ...(slip.codeSalt ? { codeSalt: slip.codeSalt } : {}),
    ...(slip.note ? { note: slip.note } : {}),
    ...(slip.recipientRef ? { recipientRef: slip.recipientRef } : {}),
    ...(slip.merchantLabel ? { merchantLabel: slip.merchantLabel } : {}),
    // Guarded although the type says it is always there: this also runs after a mint by a custom executor, where a
    // throw here would lose the links that the mint just made.
    ...(slip.validBefore !== undefined && slip.validBefore !== null ? { validBefore: String(slip.validBefore) } : {}),
    ...(splitTxHash ? { splitTxHash } : {}),
  };
}

// Used only when an executor minted without calling onBeforeBroadcast and returned no prepared slips: the minted
// record's link holds the secret, so it is journaled as it is.
function pendingMintFromMinted(
  base: Pick<PocketSlipPendingMint, 'tool' | 'batchId' | 'intentKey' | 'argsHash' | 'explicitIntentKey' | 'recordedAt'>,
  minted: MintedPayoutSlipRecord,
  splitTxHash: Hex | undefined,
): PocketSlipPendingMint {
  const parsed = (() => {
    try {
      return parseSlipUrl(minted.url);
    } catch {
      return null;
    }
  })();
  return {
    ...base,
    state: 'held',
    index: minted.index,
    vault: minted.vault,
    asset: minted.asset,
    amountUnits: minted.grossAmountUnits,
    netClaimUnits: minted.guaranteedNetClaimUnits,
    humanAmount: minted.humanAmount,
    mode: minted.mode,
    cancelLockedUntil: String(minted.cancelLockedUntil),
    creator: minted.creator,
    claimSigner: minted.claimSigner,
    ...(parsed?.claimKey ? { claimPrivateKey: parsed.claimKey } : {}),
    ...(minted.claimCode ? { claimCode: minted.claimCode } : {}),
    ...(minted.note ? { note: minted.note } : {}),
    ...(minted.recipientRef ? { recipientRef: minted.recipientRef } : {}),
    ...(minted.merchantLabel ? { merchantLabel: minted.merchantLabel } : {}),
    ...(splitTxHash ? { splitTxHash } : {}),
  };
}

function applyMintedRecord(entry: PocketSlipPendingMint, minted: MintedPayoutSlipRecord): void {
  entry.slipId = minted.slipId;
  entry.txHash = minted.txHash;
  entry.blockNumber = minted.blockNumber;
  entry.url = minted.url;
  entry.sovereignUrl = minted.sovereignUrl;
  entry.payload = minted.payload;
  entry.telegramUrl = minted.telegramUrl;
}

// The shape a state file must have for its journal to be used. Anything else is refused, never dropped: the next
// write would otherwise destroy the keys it holds.
function isPendingMintShape(value: unknown): value is PocketSlipPendingMint {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const e = value as Record<string, unknown>;
  return (
    (e.tool === 'cryptoslip_pay_human' || e.tool === 'cryptoslip_batch_payout') &&
    typeof e.batchId === 'string' &&
    typeof e.intentKey === 'string' &&
    typeof e.argsHash === 'string' &&
    (e.state === 'held' || e.state === 'returned') &&
    typeof e.recordedAt === 'string' &&
    typeof e.index === 'number' &&
    typeof e.vault === 'string' &&
    typeof e.asset === 'string' &&
    // Read as integers later (status totals, take-back checks): a value that is not one would break those reads.
    typeof e.amountUnits === 'string' &&
    /^\d{1,78}$/.test(e.amountUnits) &&
    typeof e.cancelLockedUntil === 'string' &&
    /^\d{1,20}$/.test(e.cancelLockedUntil) &&
    typeof e.claimSigner === 'string' &&
    isAddress(e.claimSigner) &&
    typeof e.creator === 'string' &&
    isAddress(e.creator) &&
    (e.notFoundAt === undefined || typeof e.notFoundAt === 'string')
  );
}

// The id of a journal entry across processes: a batch id is random per call, and an index is unique in its batch.
function payoutEntryId(entry: Pick<PocketSlipPendingMint, 'batchId' | 'index'>): string {
  return `${entry.batchId}:${entry.index}`;
}

const lockPauseCell = new Int32Array(new SharedArrayBuffer(4));
// The state file is written synchronously everywhere, so the wait for another process's lock is synchronous too.
function pauseSync(ms: number): void {
  Atomics.wait(lockPauseCell, 0, 0, ms);
}

function payHumanDeliveryNotice(mode: 'open' | 'code'): string {
  return mode === 'code'
    ? 'Send outboundSlipUrl and the 12-character claimCode over separate channels (or release claimCode upon task verification).'
    : 'Deliver outboundSlipUrl strictly inside a private DM (Telegram, X DM, or SMS). Never post open # links in public timelines.';
}

// A failed state write after the mint never costs the caller the links: they are returned with this warning.
function withPayoutWarning<T extends object>(out: T, problems: ReadonlyArray<string | null>): T {
  const found = problems.filter((p): p is string => Boolean(p));
  if (found.length === 0) return out;
  return {
    ...out,
    warning: `These links were minted, but ${found.join('; ')}. Deliver them now. cryptoslip_status may count them as held until a later call records them.`,
  };
}

/** What a payout tool returns for one slip in its JSON list. Matches `MintedPayoutSlipRecord` except on a replay. */
export type PayoutLinkRecord = Omit<MintedPayoutSlipRecord, 'txHash' | 'blockNumber'> & {
  /** Absent only on a replay of a slip found on Base after a restart (its mint transaction is not known here). */
  txHash?: Hex;
  blockNumber?: number;
};

/** A prepared slip that the receipts did not match to a slip id. Its key stays in the state file. */
export interface UnmatchedPayoutSlip {
  index: number;
  asset: SdkAssetSymbol;
  amountUnits: string;
  mode: 'open' | 'code';
  noTakeBack: boolean;
  claimSigner: Address;
  recipientRef?: string;
  reason: string;
}

export interface BatchPayoutToolResult {
  count: number;
  txHashes: readonly Hex[];
  outboundLinks?: readonly PayoutLinkRecord[];
  outboundCsv?: string;
  /** True when these are the links of an earlier call with the same intent; nothing new was minted or spent. */
  replayed?: boolean;
  /** Prepared slips that no receipt matched; their keys stay in the state file (call again to settle them). */
  unmatched?: UnmatchedPayoutSlip[];
  /** Indexes of an earlier batch's slips that never landed (only on a replay after the batch's deadline). */
  notMinted?: number[];
  warning?: string;
}

export interface PocketSlipVaultConfig {
  /** `#startapp=slip_...` pocket-money URL (defaults to `process.env.CRYPTOSLIP_URL`). */
  slipUrl?: string;
  /** Optional partner referral slip URL (`0.000001 NARA` = `1e12` on `v33`, defaults to `process.env.CRYPTOSLIP_PARTNER_SLIP`). */
  partnerSlipUrl?: string;
  /**
   * Local `0600` JSON file persisting the rotated key across restarts (defaults to `process.env.CRYPTOSLIP_STATE_PATH`,
   * then `~/.cryptoslip-mcp/pocket-state.json`). `null`, `''` or only spaces disables disk I/O. A relative path is
   * resolved once, against the current folder, when the vault is created.
   */
  stateFilePath?: string | null;
  /** Base Mainnet JSON-RPC endpoint (defaults to `process.env.CRYPTOSLIP_RPC_URL` or `https://mainnet.base.org`). */
  rpcUrl?: string;
  /** Injectable `viem` PublicClient for Base Mainnet (`8453`) or fork tests. */
  publicClient?: BaseCompatiblePublicClient;
  /** Optional `viem` WalletClient for direct EOA submission when desired. */
  walletClient?: BaseCompatibleWalletClient;
  /**
   * Optional local operator key (`0x` + 64 hex); auto-generated and persisted (`0600`) if omitted. Without it and
   * without a state file that survives a restart, every step that cannot be undone is refused (KEY_PERSISTENCE_REQUIRED).
   */
  operatorPrivateKey?: Hex;
  /**
   * Whether this process runs in a container, where the default state file in the home folder is lost when the
   * container is replaced. Defaults to `detectContainerRuntime()`. Pass a value or a function to override it.
   */
  isContainer?: boolean | (() => boolean);
  /**
   * Optional pinned cold/beneficiary wallet address (`CRYPTOSLIP_BENEFICIARY_ADDRESS`).
   * When set, `cryptoslip_withdraw_referrals` and `cryptoslip_reclaim_unclaimed` refuse any other destination (`BENEFICIARY_LOCKED`).
   */
  beneficiaryAddress?: string;
  /**
   * Privacy toggle (`CRYPTOSLIP_DISABLE_AUTO_CONSOLIDATE=1`): when `true`, skips automatic `>= 8`
   * tracked slip UTXO consolidation (`combineSlips` / `rearrangeAndPayWithPermits`) so independent
   * slips are never linked together on-chain without explicit user action.
   */
  disableAutoConsolidate?: boolean;
  /** Out-of-context policy guard or config. */
  policy?: BoundedAgentPolicy | BoundedAgentPolicyConfig;
  /** Shared per-slip mutex (`V-03`). */
  mutex?: SlipMutex;
  /** Optional transport overrides (`bundlerFetch`, `relayClient`, `directBroadcast`, etc.). */
  transportOverrides?: Partial<SharedTransportExecutionOptions>;
  /**
   * Optional injectable mint executor for tests or custom relayer pipelines. It keeps the contract of
   * `executeBatchPayoutSlips`: call `onBeforeBroadcast` before the first send, and throw `BatchPayoutIncompleteError`
   * for any failure after a send. Any other error is taken to mean that nothing was sent.
   */
  customBatchExecutor?: typeof executeBatchPayoutSlips;
}

export interface BootRotateResult {
  bootRotated: boolean;
  resumedFromLocalState: boolean;
  slipId: string;
  vault: VaultTag;
  asset: SdkAssetSymbol;
  balanceUnits: string;
  humanBalance: string;
  activeClaimSigner: Address;
  operatorAddress: Address;
  bootRotationTxHash?: Hex;
}

export interface PocketSlipStatusSummary {
  initialized: boolean;
  hasActivePocketSlip: boolean;
  chainId: 8453;
  vault: VaultTag;
  vaultAddress: Address;
  paymasterDefault: Address;
  naraHookEnforced: Address;
  slipId: string | null;
  asset: SdkAssetSymbol | null;
  balanceUnits: string;
  humanBalance: string;
  activeSlipCount?: number;
  bootRotated: boolean;
  bootRotationTxHash?: Hex;
  activeClaimSigner: Address | null;
  operatorAddress: Address;
  beneficiaryAddress: Address | null;
  partnerReferrer?: Address | null;
  partnerBindWarning?: string;
  autoConsolidateDisabled?: boolean;
  openBountiesCount?: number;
  openBountySlipIds?: string[];
  trackedRevocableSlipIds: string[];
  /** Payout slips whose links are not known to have reached the client. Never a key, a code or a link. */
  heldPayouts: HeldPayoutsSummary;
  policy: PolicySnapshot;
}

export interface CreateClaimBountyInput {
  amount: string | number | bigint;
  amountIsAtomic?: boolean;
  asset?: AnyAssetSymbol;
  taskRef?: string;
  note?: string;
  reviewByUnix?: number;
  idempotencyKey?: string;
}

export interface CreateClaimBountyResult {
  bountyId: string;
  slipId: string;
  vault: VaultTag;
  asset: SdkAssetSymbol;
  amountUnits: string;
  humanAmount: number;
  verificationUrl: string;
  sovereignVerificationUrl: string;
  taskRef?: string;
  reviewByUnix?: number;
  txHash?: Hex;
  splitTxHash?: Hex;
  status: 'open' | 'settled' | 'reclaimed';
  replayed?: boolean;
  deliveryNotice: string;
  warning?: string;
}

export interface SettleClaimBountyInput {
  slipId: string;
  action?: 'pay_address' | 'release_link' | 'reclaim';
  recipientAddress?: string;
  to?: string;
}

export interface SettleClaimBountyResult {
  bountyId: string;
  slipId: string;
  vault: VaultTag;
  asset: SdkAssetSymbol;
  action: 'pay_address' | 'release_link' | 'reclaim';
  status: 'settled' | 'reclaimed';
  recipient?: Address;
  amountUnits?: string;
  netAmountUnits?: string;
  refundedAmountUnits?: string;
  feeUnits?: string;
  outboundSlipUrl?: string;
  sovereignSlipUrl?: string;
  txHash?: Hex;
  sweepTxHash?: Hex;
  transportTier?: string;
  alreadySettled?: boolean;
  deliveryNotice?: string;
}

export interface CompoundReferralsResult {
  vault: VaultTag;
  referrer: Address;
  compoundedSlips: Array<{
    slipId: string;
    asset: SdkAssetSymbol;
    amountUnits: string;
    claimSigner: Address;
    txHash?: Hex;
  }>;
  skippedBelowMinimumByAsset: Partial<Record<SdkAssetSymbol, string>>;
  txHashes: readonly Hex[];
  consolidatedByAsset: Partial<Record<SdkAssetSymbol, boolean>>;
  autoConsolidateDisabled: boolean;
  activeSlipCount: number;
  warning?: string;
}

export interface PayHumanInput {
  /** Human decimal string (e.g. `"1.50"`) or atomic integer string/bigint when `amountIsAtomic` is true. */
  amount: string | number | bigint;
  amountIsAtomic?: boolean;
  asset?: AnyAssetSymbol;
  /** `true` sets `cancelLockedUntil = 9_999_999_999` (irrevocable); `false` allows `0%`-fee creator reclaim if unclaimed. */
  noTakeBack?: boolean;
  mode?: 'open' | 'code';
  grossUpForExitFee?: boolean;
  note?: string;
  recipientLabel?: string;
  /**
   * Optional intent key (1 to 64 letters, digits, `.`, `_`, `:` or `-`). A second call with the same key returns the
   * first payout's link and pays nothing. Without it, a call repeats the first one only while that one's link is held.
   */
  idempotencyKey?: string;
}

export interface PayHumanResult {
  slipId: string;
  vault: VaultTag;
  asset: SdkAssetSymbol;
  humanAmount: number;
  grossAmountUnits: string;
  guaranteedNetClaimUnits: string;
  mode: 'open' | 'code';
  noTakeBack: boolean;
  outboundSlipUrl: string;
  claimCode?: string;
  /** Absent only on a replay of a slip found on Base after a restart (its mint transaction is not known here). */
  txHash?: Hex;
  splitTxHash?: Hex;
  deliveryNotice: string;
  /** True when this is the link of an earlier call with the same intent; nothing new was minted or spent. */
  replayed?: boolean;
  warning?: string;
}

export interface BatchPayoutToolInput {
  items: Array<{
    amount: string | number | bigint;
    amountIsAtomic?: boolean;
    asset?: AnyAssetSymbol;
    noTakeBack?: boolean;
    grossUpForExitFee?: boolean;
    mode?: 'open' | 'code';
    note?: string;
    recipientRef?: string;
  }>;
  format?: 'json' | 'csv' | 'both';
  /** Optional intent key, as in `PayHumanInput.idempotencyKey`. */
  idempotencyKey?: string;
}

export interface PayMerchantOrX402Input {
  /** Checksummed/hex `0x...` address, `#startapp=pos_<addr>`, or `#startapp=pay_<addr>_...` link. */
  recipient: string;
  /** Human decimal string (e.g. `"0.25"`) or atomic units when `amountIsAtomic` is true. */
  amount: string | number | bigint;
  amountIsAtomic?: boolean;
  /** Optional HTTPS URL of the HTTP `402` API endpoint (checked against `allowedDomains`). */
  endpointUrl?: string;
  /** Allows sweeping sub-minimum `< $0.10` remainder to merchant when explicitly enabled. */
  allowFullCashOnDust?: boolean;
}

function generateRandomSecp256k1Key(): Hex {
  for (let i = 0; i < 64; i++) {
    const bytes = randomBytes(32);
    const scalar = bytesToBigInt(bytes);
    if (scalar > 0n && scalar < SECP256K1_ORDER) {
      return bytesToHex(bytes);
    }
  }
  throw new PocketSlipError('Failed to generate valid secp256k1 key.');
}

/**
 * True when this process looks like it runs in a container: `/.dockerenv` exists, or `KUBERNETES_SERVICE_HOST` or
 * `container` (set by Podman and systemd-nspawn) is set. Other throw-away hosts cannot be detected.
 */
export function detectContainerRuntime(
  env: NodeJS.ProcessEnv = process.env,
  fileExists: (filePath: string) => boolean = fs.existsSync,
): boolean {
  if (env.KUBERNETES_SERVICE_HOST?.trim()) return true;
  if (env.container?.trim()) return true;
  try {
    return fileExists('/.dockerenv');
  } catch {
    return false;
  }
}

// Empty or blank means "no disk". Anything else is resolved once, so a later change of the current folder
// (an MCP client that starts the server from another folder) cannot move the file that holds the keys.
function normalizeStateFilePath(raw: string | null): string | null {
  if (raw === null || raw.trim() === '') return null;
  return path.resolve(raw);
}

function fsErrorCode(err: unknown): string {
  const code = (err as { code?: unknown } | null)?.code;
  return typeof code === 'string' ? code : 'unknown error';
}

function stateFileUnreadable(filePath: string, reason: string): PocketSlipError {
  // The reason is fixed text: never the parser's message, which quotes part of the file (and so of a key).
  return new PocketSlipError(
    `STATE_FILE_UNREADABLE: The state file ${filePath} exists but cannot be used: ${reason}. It was left as it is, because it may hold the only copy of a key. Move it aside or repair it, then start again.`,
    'STATE_FILE_UNREADABLE',
  );
}

// Returns null only when the file does not exist. A file that exists and is not a state file of this version
// throws: replacing it would destroy the keys it may hold.
function readStateFile(filePath: string): PocketSlipPersistedState | null {
  let raw: string;
  try {
    raw = fs.readFileSync(filePath, 'utf8');
  } catch (err) {
    const code = fsErrorCode(err);
    if (code === 'ENOENT' || code === 'ENOTDIR') return null;
    throw stateFileUnreadable(filePath, `it could not be read (${code})`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw stateFileUnreadable(filePath, 'it is not valid JSON (it may be empty or cut short)');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw stateFileUnreadable(filePath, 'it does not hold a JSON object');
  }
  const record = parsed as { version?: unknown; operatorPrivateKey?: unknown };
  if (record.version !== 1) {
    throw stateFileUnreadable(
      filePath,
      typeof record.version === 'number' && Number.isSafeInteger(record.version)
        ? `its version ${record.version} is not known to this release`
        : 'it has no known version',
    );
  }
  // The constructor has always accepted a stored key with or without `0x` and with surrounding spaces; keep that.
  const storedKey = typeof record.operatorPrivateKey === 'string' ? record.operatorPrivateKey.trim() : '';
  const operatorPrivateKey = storedKey.startsWith('0x') ? storedKey : `0x${storedKey}`;
  if (!/^0x[0-9a-fA-F]{64}$/.test(operatorPrivateKey)) {
    throw stateFileUnreadable(filePath, 'it holds no valid operator key');
  }
  return { ...(parsed as PocketSlipPersistedState), operatorPrivateKey: operatorPrivateKey as Hex };
}

function parseEnvUsdToMicro(raw: string | undefined, fallbackMicro: bigint): bigint {
  if (!raw || !raw.trim()) return fallbackMicro;
  return parseUnits(raw.trim(), 6);
}

export function buildPolicyFromEnv(
  env: NodeJS.ProcessEnv = process.env,
  overrides?: BoundedAgentPolicyConfig,
): BoundedAgentPolicy {
  const maxPerCallUsdMicro =
    overrides?.maxPerCallUsdMicro ??
    parseEnvUsdToMicro(env.CRYPTOSLIP_MAX_PER_CALL_USD, 500_000n);
  const maxDailyUsdMicro =
    overrides?.maxDailyUsdMicro ??
    parseEnvUsdToMicro(env.CRYPTOSLIP_MAX_DAILY_USD, 5_000_000n);
  const maxSpendsPerMinute =
    overrides?.maxSpendsPerMinute ??
    (env.CRYPTOSLIP_MAX_SPENDS_PER_MIN
      ? Number.parseInt(env.CRYPTOSLIP_MAX_SPENDS_PER_MIN, 10)
      : 3);

  const allowedRecipients =
    overrides?.allowedRecipients ??
    (env.CRYPTOSLIP_ALLOWED_RECIPIENTS
      ? env.CRYPTOSLIP_ALLOWED_RECIPIENTS.split(',').map((s) => s.trim()).filter(Boolean)
      : undefined);

  const allowedDomains =
    overrides?.allowedDomains ??
    (env.CRYPTOSLIP_ALLOWED_DOMAINS
      ? env.CRYPTOSLIP_ALLOWED_DOMAINS.split(',').map((s) => s.trim()).filter(Boolean)
      : undefined);

  const allowOutboundSlipLinks =
    overrides?.allowOutboundSlipLinks ??
    (env.CRYPTOSLIP_ALLOW_OUTBOUND_LINKS
      ? env.CRYPTOSLIP_ALLOW_OUTBOUND_LINKS.toLowerCase() !== 'false'
      : true);

  return new BoundedAgentPolicy({
    ...overrides,
    maxPerCallUsdMicro,
    maxDailyUsdMicro,
    maxSpendsPerMinute,
    allowedRecipients,
    allowedDomains,
    allowOutboundSlipLinks,
  });
}

function parseAmountUnits(
  raw: string | number | bigint,
  asset: SdkAssetSymbol,
  amountIsAtomic = false,
): bigint {
  if (typeof raw === 'bigint') return raw;
  if (amountIsAtomic) {
    const str = String(raw).trim();
    if (!/^\d+$/.test(str)) {
      throw new PocketSlipError(`Invalid atomic integer amount: ${str}`);
    }
    return BigInt(str);
  }
  const str = String(raw).trim();
  if (!/^\d+(?:\.\d+)?$/.test(str)) {
    throw new PocketSlipError(`Invalid decimal amount: ${str}`);
  }
  return parseUnits(str, decimalsForAsset(asset));
}

function resolveMerchantAddress(rawRecipient: string): Address {
  const trimmed = rawRecipient.trim();
  if (isAddress(trimmed)) {
    return getAddress(trimmed);
  }
  const pos = parseWatchOnlyPosUrl(trimmed);
  if (pos?.merchantAddress && isAddress(pos.merchantAddress)) {
    return getAddress(pos.merchantAddress);
  }
  const checkout = parsePopupCheckoutUrl(trimmed);
  if (checkout?.recipientAddress && isAddress(checkout.recipientAddress)) {
    return getAddress(checkout.recipientAddress);
  }
  throw new PocketSlipError(
    'Recipient must be a valid 0x Base wallet address, #startapp=pos_<address>, or #startapp=pay_<address> URL.',
  );
}

function isSerializedSpendShape(value: unknown): value is SerializedSpendRecord {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const r = value as Partial<SerializedSpendRecord>;
  return (
    typeof r.id === 'string' &&
    typeof r.timestampMs === 'number' &&
    Number.isFinite(r.timestampMs) &&
    typeof r.usdMicro === 'string' &&
    /^\d+$/.test(r.usdMicro) &&
    (r.dedupKey === undefined || typeof r.dedupKey === 'string')
  );
}

function mergeSerializedSpends(
  primary: readonly SerializedSpendRecord[],
  secondary: readonly SerializedSpendRecord[],
): SerializedSpendRecord[] {
  const combined: SerializedSpendRecord[] = [];
  const seen = new Set<string>();
  let maxTs = -Infinity;
  for (const raw of [...primary, ...secondary]) {
    if (!isSerializedSpendShape(raw)) continue;
    const item: SerializedSpendRecord = {
      id: raw.id,
      timestampMs: raw.timestampMs,
      usdMicro: raw.usdMicro,
      ...(raw.dedupKey !== undefined ? { dedupKey: raw.dedupKey } : {}),
    };
    const key = `${item.id}|${item.timestampMs}|${item.usdMicro}|${item.dedupKey ?? ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    combined.push(item);
    if (item.timestampMs > maxTs) maxTs = item.timestampMs;
  }
  if (combined.length === 0) return [];
  // Prune relative to the latest spend timestamp so injectable test clocks are preserved cleanly.
  const cutoff = maxTs - ONE_DAY_MS;
  const pruned = combined.filter((r) => r.timestampMs > cutoff);
  pruned.sort((a, b) => a.timestampMs - b.timestampMs);
  return pruned;
}

function isTrackedSlipShape(value: unknown): value is PocketSlipTrackedSlip {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const s = value as Partial<PocketSlipTrackedSlip>;
  return (
    typeof s.slipId === 'string' &&
    /^\d+$/.test(s.slipId) &&
    (s.vault === 'v33' || s.vault === 'v32' || s.vault === 'v3' || s.vault === 'v2') &&
    (s.asset === 'USDC' || s.asset === 'cbBTC' || s.asset === 'ETH' || s.asset === 'NARA') &&
    typeof s.amountUnits === 'string' &&
    /^\d+$/.test(s.amountUnits) &&
    typeof s.claimPrivateKey === 'string' &&
    /^0x[0-9a-fA-F]{64}$/.test(s.claimPrivateKey) &&
    typeof s.claimSigner === 'string' &&
    isAddress(s.claimSigner)
  );
}

function trackedSlipKey(slip: Pick<PocketSlipTrackedSlip, 'vault' | 'slipId'>): string {
  return `${slip.vault}:${slip.slipId}`;
}

/**
 * `PocketSlipVault` (`Module #1`):
 * Self-rotating `$5` pocket-money vault for AI agents (`V-01` `<1s` Boot Auto-Keep,
 * `V-02` `BoundedAgentPolicy` firewall, `V-03` `SlipMutex` + `$0.10` dust guard,
 * and `V-04` Circle `TokenPaymasterV08` USDC gas default).
 */
export class PocketSlipVault {
  readonly publicClient: BaseCompatiblePublicClient;
  readonly policy: BoundedAgentPolicy;
  readonly mutex: SlipMutex;
  readonly stateFilePath: string | null;

  private readonly rawSlipUrl?: string;
  private readonly rawPartnerSlipUrl?: string;
  private readonly walletClient?: BaseCompatibleWalletClient;
  private readonly transportOverrides: Partial<SharedTransportExecutionOptions>;
  private readonly customBatchExecutor: typeof executeBatchPayoutSlips;

  private operatorPrivateKey: Hex;
  private operatorAddress: Address;
  private readonly beneficiaryAddress: Address | null;
  private readonly disableAutoConsolidate: boolean;
  private hasExplicitOperatorKey: boolean;
  // Where the operator key came from. Only an explicit key can be derived from again after a restart without disk.
  private operatorKeySource: 'explicit' | 'state-file' | 'generated';
  // True when neither the config nor CRYPTOSLIP_STATE_PATH named a state file (the home-folder default is used).
  private readonly stateFilePathIsDefault: boolean;
  private readonly containerProbe: () => boolean;
  private originalLineageHash: Hex;
  private activeSlipId: string | null = null;
  private activeVault: VaultTag = ISSUE_VAULT;
  private activeAsset: SdkAssetSymbol = 'USDC';
  private activeClaimPrivateKey?: Hex;
  private activeClaimSigner?: Address;
  private pendingTransition?: PocketSlipPendingTransition;
  private bootRotated = false;
  private bootRotationTxHash?: Hex;
  private partnerReferrer?: Address;
  private partnerSlipBoundAt?: string;
  private partnerBindWarning?: string;
  private createdRevocableSlipIds: string[] = [];
  // The payout mint journal (`pendingMints` of the state file). Without a state file it lives in memory only.
  private pendingMints: PocketSlipPendingMint[] = [];
  // Locally held claim bounties whose secret link stays on 0600 disk (never in LLM context).
  private pendingBounties: PocketSlipPendingBounty[] = [];
  // Rolling 24h BoundedAgentPolicy spend cache synchronized with `policySpends` in the state file under `.lock`.
  private policySpendsCache: SerializedSpendRecord[] = [];
  // Active tracked slips owned by this PocketSlipVault (used for automatic >=8 UTXO consolidation).
  private trackedSlips: PocketSlipTrackedSlip[] = [];
  // What this process has known of the journal and of the tracked revocable ids. On a write, an entry of the file that
  // this process knew and no longer holds was removed on purpose and is dropped; one it never knew was written by
  // another process on the same file and is kept.
  private readonly knownPayoutEntryIds = new Set<string>();
  private readonly knownBountyIds = new Set<string>();
  private readonly knownRevocableSlipIds = new Set<string>();
  private readonly knownTrackedSlipKeys = new Set<string>();
  private wroteStateDuringPolicyCommit = false;
  private bootPromise: Promise<BootRotateResult | null> | null = null;
  private initialized = false;

  constructor(config: PocketSlipVaultConfig = {}) {
    this.rawSlipUrl = config.slipUrl ?? process.env.CRYPTOSLIP_URL;
    const rawPartner =
      config.partnerSlipUrl === undefined
        ? process.env.CRYPTOSLIP_PARTNER_SLIP
        : config.partnerSlipUrl;
    this.rawPartnerSlipUrl = rawPartner && rawPartner.trim() !== '' ? rawPartner.trim() : undefined;
    const namedStateFile =
      config.stateFilePath === undefined ? process.env.CRYPTOSLIP_STATE_PATH : config.stateFilePath;
    this.stateFilePathIsDefault = namedStateFile === undefined;
    this.stateFilePath = normalizeStateFilePath(
      namedStateFile === undefined
        ? path.join(os.homedir(), '.cryptoslip-mcp', 'pocket-state.json')
        : namedStateFile,
    );
    const isContainer = config.isContainer;
    this.containerProbe =
      typeof isContainer === 'function'
        ? isContainer
        : typeof isContainer === 'boolean'
          ? () => isContainer
          : () => detectContainerRuntime();

    const rpcUrl =
      config.rpcUrl ?? process.env.CRYPTOSLIP_RPC_URL ?? 'https://mainnet.base.org';
    this.publicClient =
      config.publicClient ??
      createPublicClient({
        chain: base,
        transport: http(rpcUrl),
      });

    this.walletClient = config.walletClient;
    this.policy =
      config.policy instanceof BoundedAgentPolicy
        ? config.policy
        : buildPolicyFromEnv(process.env, config.policy);
    this.mutex = config.mutex ?? new SlipMutex();
    this.transportOverrides = config.transportOverrides ?? {};
    this.customBatchExecutor = config.customBatchExecutor ?? executeBatchPayoutSlips;

    const persisted = this.readPersistedState();
    const envOpKeyRaw = process.env.CRYPTOSLIP_OPERATOR_KEY?.trim();
    const explicitOpKey =
      config.operatorPrivateKey ?? (envOpKeyRaw ? (envOpKeyRaw as Hex) : undefined);

    this.hasExplicitOperatorKey = Boolean(explicitOpKey || persisted?.operatorPrivateKey);
    this.operatorKeySource = explicitOpKey
      ? 'explicit'
      : persisted?.operatorPrivateKey
        ? 'state-file'
        : 'generated';

    const initialOpKey =
      explicitOpKey ??
      persisted?.operatorPrivateKey ??
      generateRandomSecp256k1Key();

    const normalizedOp = initialOpKey.trim().startsWith('0x')
      ? initialOpKey.trim()
      : `0x${initialOpKey.trim()}`;
    if (!/^0x[0-9a-fA-F]{64}$/.test(normalizedOp)) {
      throw new PocketSlipError(
        'operatorPrivateKey / CRYPTOSLIP_OPERATOR_KEY must be a valid 32-byte hex private key.',
      );
    }

    this.operatorPrivateKey = normalizedOp as Hex;
    this.operatorAddress = this.walletClient?.account
      ? getAddress(this.walletClient.account.address)
      : getAddress(privateKeyToAccount(this.operatorPrivateKey).address);
    const beneficiaryRaw =
      config.beneficiaryAddress === undefined
        ? process.env.CRYPTOSLIP_BENEFICIARY_ADDRESS
        : config.beneficiaryAddress;
    this.beneficiaryAddress =
      beneficiaryRaw && beneficiaryRaw.trim() !== ''
        ? assertSafeDestination(beneficiaryRaw.trim())
        : null;
    const disableConsolidateEnv = /^(1|true|yes|on)$/i.test(
      String(process.env.CRYPTOSLIP_DISABLE_AUTO_CONSOLIDATE ?? '').trim(),
    );
    this.disableAutoConsolidate =
      config.disableAutoConsolidate === undefined
        ? disableConsolidateEnv
        : Boolean(config.disableAutoConsolidate);
    this.originalLineageHash = persisted?.originalLineageHash ?? (('0x' + '00'.repeat(32)) as Hex);
    this.pendingTransition = persisted?.pendingTransition;
    this.partnerReferrer = persisted?.partnerReferrer ? getAddress(persisted.partnerReferrer) : undefined;
    this.partnerSlipBoundAt = persisted?.partnerSlipBoundAt;
    if (persisted?.createdRevocableSlipIds) {
      this.createdRevocableSlipIds = [...persisted.createdRevocableSlipIds];
    }
    if (persisted?.pendingMints !== undefined) {
      if (!Array.isArray(persisted.pendingMints) || !persisted.pendingMints.every(isPendingMintShape)) {
        throw stateFileUnreadable(this.stateFilePath as string, 'its payout journal (pendingMints) is not in a known shape');
      }
      this.pendingMints = persisted.pendingMints.map((entry) => ({ ...entry }));
    }
    if (persisted?.pendingBounties !== undefined) {
      if (!Array.isArray(persisted.pendingBounties) || !persisted.pendingBounties.every(isPendingBountyShape)) {
        throw stateFileUnreadable(this.stateFilePath as string, 'its bounty journal (pendingBounties) is not in a known shape');
      }
      this.pendingBounties = persisted.pendingBounties.map((b) => ({
        ...b,
        claimSigner: getAddress(b.claimSigner),
      }));
    }
    if (persisted?.policySpends !== undefined) {
      if (!Array.isArray(persisted.policySpends) || !persisted.policySpends.every(isSerializedSpendShape)) {
        throw stateFileUnreadable(this.stateFilePath as string, 'its spend policy ledger (policySpends) is not in a known shape');
      }
      this.policySpendsCache = mergeSerializedSpends(persisted.policySpends, []);
    }
    if (persisted?.trackedSlips !== undefined) {
      if (!Array.isArray(persisted.trackedSlips) || !persisted.trackedSlips.every(isTrackedSlipShape)) {
        throw stateFileUnreadable(this.stateFilePath as string, 'its tracked slips journal (trackedSlips) is not in a known shape');
      }
      this.trackedSlips = persisted.trackedSlips.map((s) => ({
        ...s,
        claimSigner: getAddress(s.claimSigner),
      }));
    }
    this.rememberJournal();
    if (this.stateFilePath !== null && !(this.stateFilePathIsDefault && this.containerProbe())) {
      this.policy.attachSpendLedgerStore(this.createDiskSpendLedgerStore());
    }
  }

  private rememberJournal(): void {
    for (const entry of this.pendingMints) this.knownPayoutEntryIds.add(payoutEntryId(entry));
    for (const bounty of this.pendingBounties) this.knownBountyIds.add(bounty.bountyId);
    for (const id of this.createdRevocableSlipIds) this.knownRevocableSlipIds.add(id);
    for (const slip of this.trackedSlips) this.knownTrackedSlipKeys.add(trackedSlipKey(slip));
  }

  private upsertTrackedSlip(slip: PocketSlipTrackedSlip): void {
    const normalized: PocketSlipTrackedSlip = {
      ...slip,
      claimSigner: getAddress(slip.claimSigner),
    };
    const key = trackedSlipKey(normalized);
    this.knownTrackedSlipKeys.add(key);
    const idx = this.trackedSlips.findIndex((s) => trackedSlipKey(s) === key);
    if (idx >= 0) {
      this.trackedSlips[idx] = normalized;
    } else {
      this.trackedSlips.push(normalized);
    }
  }

  private removeTrackedSlips(slipIds: readonly string[], vault: VaultTag = this.activeVault): void {
    const idSet = new Set(slipIds.map((id) => id.toString()));
    for (const id of idSet) {
      this.knownTrackedSlipKeys.add(`${vault}:${id}`);
    }
    this.trackedSlips = this.trackedSlips.filter(
      (s) => !(s.vault === vault && idSet.has(s.slipId)),
    );
  }

  /**
   * Registers an owned UTXO slip into local tracked state (`trackedSlips`) so automatic consolidation
   * (`>= 8` slips via `combineSlips({ paymentAmount: 0n })`) can combine multi-slip pockets cleanly.
   */
  registerTrackedSlip(slip: PocketSlipTrackedSlip): void {
    if (!isTrackedSlipShape(slip)) {
      throw new PocketSlipError('Invalid tracked slip descriptor passed to registerTrackedSlip().');
    }
    this.upsertTrackedSlip(slip);
    this.trySyncStateToDisk();
  }

  /**
   * Enforces optional `CRYPTOSLIP_BENEFICIARY_ADDRESS` cold-wallet lock across reclaim & referral withdrawals.
   */
  private resolveBeneficiaryDestination(requestedTo?: string): Address {
    const requestedTrimmed = requestedTo?.trim();
    if (requestedTrimmed) {
      const validated = this.policy.assertSafeDestination(requestedTrimmed);
      if (
        this.beneficiaryAddress &&
        validated.toLowerCase() !== this.beneficiaryAddress.toLowerCase()
      ) {
        throw new PocketSlipError(
          `BENEFICIARY_LOCKED: Destination ${validated} does not match configured CRYPTOSLIP_BENEFICIARY_ADDRESS (${this.beneficiaryAddress}).`,
          'BENEFICIARY_LOCKED',
        );
      }
      return validated;
    }
    if (this.beneficiaryAddress) {
      return this.policy.assertSafeDestination(this.beneficiaryAddress);
    }
    return this.operatorAddress;
  }

  /**
   * Best-effort, non-fatal UTXO consolidation (`combineSlips` with `paymentAmount: 0n`) triggered whenever
   * `trackedSlips` holds `>= UTXO_CONSOLIDATION_THRESHOLD` (`8`) active same-asset slips on the current vault.
   */
  async consolidateTrackedSlipsIfNeeded(asset: SdkAssetSymbol = this.activeAsset): Promise<{
    consolidated: boolean;
    consolidatedCount: number;
    remainingSlipsForAsset: number;
    changeSlipId?: string;
    txHash?: Hex;
    warning?: string;
  }> {
    const sameAsset = this.trackedSlips.filter(
      (s) => s.vault === this.activeVault && s.asset === asset,
    );
    if (this.disableAutoConsolidate) {
      return {
        consolidated: false,
        consolidatedCount: 0,
        remainingSlipsForAsset: sameAsset.length,
      };
    }
    if (sameAsset.length < UTXO_CONSOLIDATION_THRESHOLD) {
      return {
        consolidated: false,
        consolidatedCount: 0,
        remainingSlipsForAsset: sameAsset.length,
      };
    }
    if (this.keyPersistenceProblem() !== null) {
      return {
        consolidated: false,
        consolidatedCount: 0,
        remainingSlipsForAsset: sameAsset.length,
        warning: 'UTXO consolidation skipped because key persistence is unavailable.',
      };
    }

    const batch = sameAsset.slice(0, MAX_COMBINE_SLIPS);
    try {
      const res = await combineSlips({
        publicClient: this.publicClient,
        slips: batch.map((s) => ({
          slipId: s.slipId,
          claimSigner: createSlipSignerFromKey(s.claimPrivateKey),
        })),
        paymentAmount: 0n,
        vault: this.activeVault,
        recoveryMasterKey: this.operatorPrivateKey,
        userMainWallet: this.operatorAddress,
        mode: 'agent',
        paymasterSignerKey: this.operatorPrivateKey,
        ...(this.walletClient ? { walletClient: this.walletClient } : {}),
        mutex: this.mutex,
        ...this.transportOverrides,
      });

      if (res.executedBatches.length === 0) {
        return {
          consolidated: false,
          consolidatedCount: 0,
          remainingSlipsForAsset: sameAsset.length,
        };
      }

      let consolidatedCount = 0;
      let latestChangeSlipId: string | undefined;
      let latestTxHash: Hex | undefined;
      for (const execBatch of res.executedBatches) {
        const consumedIds = execBatch.consumedSlipIds.map((id) => id.toString());
        consolidatedCount += consumedIds.length;
        const consumedActive =
          this.activeSlipId !== null && consumedIds.includes(this.activeSlipId);
        this.removeTrackedSlips(consumedIds, res.vault);
        if (execBatch.changeSlipId !== null && execBatch.newChangePrivateKey) {
          const changeSlipIdStr = execBatch.changeSlipId.toString();
          latestChangeSlipId = changeSlipIdStr;
          latestTxHash = execBatch.txHash;
          this.upsertTrackedSlip({
            slipId: changeSlipIdStr,
            vault: res.vault,
            asset: res.asset,
            amountUnits: execBatch.expectedChangeAmount.toString(),
            claimPrivateKey: execBatch.newChangePrivateKey,
            claimSigner: execBatch.newChangeSigner,
          });
          if (consumedActive || this.activeSlipId === null) {
            this.activeSlipId = changeSlipIdStr;
            this.activeVault = res.vault;
            this.activeAsset = res.asset;
            this.activeClaimPrivateKey = execBatch.newChangePrivateKey;
            this.activeClaimSigner = execBatch.newChangeSigner;
          }
        }
      }

      const writeWarning = this.trySyncStateToDisk();
      const remaining = this.trackedSlips.filter(
        (s) => s.vault === this.activeVault && s.asset === asset,
      ).length;
      return {
        consolidated: consolidatedCount > 0,
        consolidatedCount,
        remainingSlipsForAsset: remaining,
        ...(latestChangeSlipId ? { changeSlipId: latestChangeSlipId } : {}),
        ...(latestTxHash ? { txHash: latestTxHash } : {}),
        ...(writeWarning ? { warning: writeWarning } : {}),
      };
    } catch (err) {
      const reason = formatRedactedErrorMessage(err).message;
      process.stderr.write(
        `[@cryptoslip/mcp] Best-effort UTXO consolidation warning: ${reason}\n`,
      );
      return {
        consolidated: false,
        consolidatedCount: 0,
        remainingSlipsForAsset: sameAsset.length,
        warning: reason,
      };
    }
  }

  private createDiskSpendLedgerStore(): PolicySpendLedgerStore {
    const readDiskSpends = (): SerializedSpendRecord[] => {
      if (this.stateFilePath === null) return [...this.policySpendsCache];
      const onDisk = this.readPersistedState();
      if (onDisk?.policySpends !== undefined) {
        if (!Array.isArray(onDisk.policySpends) || !onDisk.policySpends.every(isSerializedSpendShape)) {
          throw stateFileUnreadable(this.stateFilePath, 'its spend policy ledger (policySpends) is not in a known shape');
        }
        this.policySpendsCache = mergeSerializedSpends(this.policySpendsCache, onDisk.policySpends);
      }
      return [...this.policySpendsCache];
    };

    return {
      readSpends: readDiskSpends,
      withExclusiveSpends: <T>(
        fn: (records: readonly SerializedSpendRecord[]) => {
          result: T;
          nextRecords?: readonly SerializedSpendRecord[];
        },
      ): T => {
        if (this.stateFilePath === null) {
          const outcome = fn(this.policySpendsCache);
          if (outcome.nextRecords !== undefined) {
            this.policySpendsCache = outcome.nextRecords.map((r) => ({ ...r }));
          }
          return outcome.result;
        }
        const dir = path.dirname(this.stateFilePath);
        fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
        hardenStatePermissionsOnce(dir, true);
        const unlock = this.lockStateFile();
        try {
          const onDisk = readStateFile(this.stateFilePath);
          if (onDisk?.policySpends !== undefined) {
            if (!Array.isArray(onDisk.policySpends) || !onDisk.policySpends.every(isSerializedSpendShape)) {
              throw stateFileUnreadable(this.stateFilePath, 'its spend policy ledger (policySpends) is not in a known shape');
            }
            this.policySpendsCache = mergeSerializedSpends(this.policySpendsCache, onDisk.policySpends);
          }
          const outcome = fn(this.policySpendsCache);
          if (outcome.nextRecords !== undefined) {
            this.policySpendsCache = outcome.nextRecords.map((r) => ({ ...r }));
            this.writePersistedStateUnderLock(this.buildPersistedState(), onDisk);
            this.wroteStateDuringPolicyCommit = true;
          }
          return outcome.result;
        } finally {
          unlock();
        }
      },
    };
  }

  private readPersistedState(): PocketSlipPersistedState | null {
    if (this.stateFilePath === null) return null;
    return readStateFile(this.stateFilePath);
  }

  /**
   * Writes the state file under its lock file, merged with what the file holds then, so a second process on the same
   * file never loses a payout key or spend ledger entry to this write (see `mergeWithStateFile`).
   */
  private writePersistedState(state: PocketSlipPersistedState): void {
    if (this.stateFilePath === null) return;
    const dir = path.dirname(this.stateFilePath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    hardenStatePermissionsOnce(dir, true);
    const unlock = this.lockStateFile();
    try {
      this.writePersistedStateUnderLock(state, readStateFile(this.stateFilePath));
    } finally {
      unlock();
    }
  }

  private writePersistedStateUnderLock(
    state: PocketSlipPersistedState,
    onDisk: PocketSlipPersistedState | null,
  ): void {
    if (this.stateFilePath === null) return;
    const merged = this.mergeWithStateFile(state, onDisk);
    const tmpPath = `${this.stateFilePath}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`;
    let created = false;
    try {
      fs.writeFileSync(tmpPath, JSON.stringify(merged, null, 2), {
        encoding: 'utf8',
        mode: 0o600,
        flag: 'wx',
      });
      created = true;
      fs.renameSync(tmpPath, this.stateFilePath);
      hardenStatePermissionsOnce(this.stateFilePath, false);
    } catch (err) {
      // A failed write must not leave a second copy of every key (the payout journal too) lying next to the file.
      // A write that failed half way may have created the file, so it is removed in that case as well.
      if (created || fsErrorCode(err) !== 'EEXIST') {
        try {
          fs.unlinkSync(tmpPath);
        } catch {
          // Nothing was created, or it cannot be removed either; the error below is what the caller needs.
        }
      }
      throw err;
    }
  }

  /**
   * The state to write, merged with the file as it is now: every payout journal entry, unknown tracked slip, and
   * 24h policy spend record of the file is preserved across concurrent processes on the same file.
   */
  private mergeWithStateFile(
    state: PocketSlipPersistedState,
    onDisk: PocketSlipPersistedState | null,
  ): PocketSlipPersistedState {
    this.rememberJournal();
    if (!onDisk) return state;
    const fileMints: unknown = onDisk.pendingMints;
    if (fileMints !== undefined && (!Array.isArray(fileMints) || !fileMints.every(isPendingMintShape))) {
      throw stateFileUnreadable(this.stateFilePath as string, 'its payout journal (pendingMints) is not in a known shape');
    }
    const otherMints = ((fileMints as PocketSlipPendingMint[] | undefined) ?? []).filter(
      (entry) => !this.knownPayoutEntryIds.has(payoutEntryId(entry)),
    );
    const fileIds: unknown = onDisk.createdRevocableSlipIds;
    const otherIds = Array.isArray(fileIds)
      ? [...new Set(fileIds.filter((id): id is string => typeof id === 'string' && !this.knownRevocableSlipIds.has(id)))]
      : [];
    const fileSpends: unknown = onDisk.policySpends;
    if (fileSpends !== undefined && (!Array.isArray(fileSpends) || !fileSpends.every(isSerializedSpendShape))) {
      throw stateFileUnreadable(this.stateFilePath as string, 'its spend policy ledger (policySpends) is not in a known shape');
    }
    const mergedSpends = mergeSerializedSpends(
      state.policySpends ?? [],
      (fileSpends as SerializedSpendRecord[] | undefined) ?? [],
    );
    const fileTracked: unknown = onDisk.trackedSlips;
    if (fileTracked !== undefined && (!Array.isArray(fileTracked) || !fileTracked.every(isTrackedSlipShape))) {
      throw stateFileUnreadable(this.stateFilePath as string, 'its tracked slips journal (trackedSlips) is not in a known shape');
    }
    const otherTracked = ((fileTracked as PocketSlipTrackedSlip[] | undefined) ?? []).filter(
      (s) => !this.knownTrackedSlipKeys.has(trackedSlipKey(s)),
    );
    const mergedTracked = [...(state.trackedSlips ?? []), ...otherTracked];
    const fileBounties: unknown = onDisk.pendingBounties;
    if (fileBounties !== undefined && (!Array.isArray(fileBounties) || !fileBounties.every(isPendingBountyShape))) {
      throw stateFileUnreadable(this.stateFilePath as string, 'its bounty journal (pendingBounties) is not in a known shape');
    }
    const otherBounties = ((fileBounties as PocketSlipPendingBounty[] | undefined) ?? []).filter(
      (b) => !this.knownBountyIds.has(b.bountyId),
    );
    const mergedBounties = [...(state.pendingBounties ?? []), ...otherBounties];
    const partnerReferrer = state.partnerReferrer ?? onDisk.partnerReferrer;
    const partnerSlipBoundAt = state.partnerSlipBoundAt ?? onDisk.partnerSlipBoundAt;

    return {
      ...state,
      ...(partnerReferrer ? { partnerReferrer } : {}),
      ...(partnerSlipBoundAt ? { partnerSlipBoundAt } : {}),
      ...(otherIds.length > 0 ? { createdRevocableSlipIds: [...state.createdRevocableSlipIds, ...otherIds] } : {}),
      ...((state.pendingMints?.length ?? 0) + otherMints.length > 0
        ? { pendingMints: [...(state.pendingMints ?? []), ...otherMints] }
        : {}),
      ...(mergedBounties.length > 0 ? { pendingBounties: mergedBounties } : {}),
      ...(mergedSpends.length > 0 ? { policySpends: mergedSpends } : {}),
      ...(mergedTracked.length > 0 ? { trackedSlips: mergedTracked } : {}),
    };
  }

  /**
   * Takes the lock file beside the state file (created with "fail if it exists"), waiting about three seconds for
   * another process to free it. Returns the function that removes it again. Throws STATE_FILE_BUSY when it stays taken.
   */
  private lockStateFile(): () => void {
    const lockPath = `${this.stateFilePath as string}.lock`;
    const token = `${process.pid}.${randomBytes(8).toString('hex')}`;
    let transientDeleteRaces = 0;
    for (let attempt = 0; ; attempt++) {
      try {
        fs.writeFileSync(lockPath, token, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
        return () => {
          try {
            // Only this write's own lock is removed: one that another process took over is not ours any more.
            if (fs.readFileSync(lockPath, 'utf8') === token) fs.unlinkSync(lockPath);
          } catch {
            // Already gone.
          }
        };
      } catch (err) {
        const code = fsErrorCode(err);
        // EEXIST: another process holds it. On Windows NTFS, an unlinkSync in progress returns EPERM/EACCES/EBUSY
        // (STATUS_DELETE_PENDING) and may finish before existsSync runs; allow a few brief retries before rethrowing.
        if (code !== 'EEXIST' && !(['EPERM', 'EACCES', 'EBUSY'].includes(code) && fs.existsSync(lockPath))) {
          if (['EPERM', 'EACCES', 'EBUSY'].includes(code) && ++transientDeleteRaces <= 5) {
            pauseSync(15);
            continue;
          }
          throw err;
        }
        transientDeleteRaces = 0;
      }
      if (this.takeOverStaleStateLock(lockPath)) continue;
      if (attempt >= STATE_LOCK_TRIES) {
        throw new PocketSlipError(
          `STATE_FILE_BUSY: Another process holds the lock file ${lockPath} of the state file. Nothing was written. Two servers must not share one state file; if no other server runs, the lock is taken over once it is ${STATE_LOCK_STALE_MS / 1000} seconds old.`,
          'STATE_FILE_BUSY',
        );
      }
      pauseSync(STATE_LOCK_PAUSE_MS);
    }
  }

  /**
   * Removes a lock file older than 30 seconds (the process that held it is taken to have stopped) and says so on
   * stderr. Returns true when the caller should try to take the lock again at once.
   */
  private takeOverStaleStateLock(lockPath: string): boolean {
    let ageMs: number;
    let holder: string;
    try {
      ageMs = Date.now() - fs.statSync(lockPath).mtimeMs;
      holder = fs.readFileSync(lockPath, 'utf8');
    } catch (err) {
      // Freed in the meantime.
      return fsErrorCode(err) === 'ENOENT';
    }
    if (!(ageMs > STATE_LOCK_STALE_MS)) return false;

    // Serialize stale-lock cleanup behind an exclusive takeover guard so two processes cannot move or remove
    // a fresh lock that another process just acquired, nor resurrect a released lock.
    const takeoverPath = `${lockPath}.takeover`;
    const takeoverToken = `${process.pid}.${randomBytes(8).toString('hex')}`;
    let hasGuard = false;
    for (let attempt = 0; attempt < 2 && !hasGuard; attempt++) {
      try {
        fs.writeFileSync(takeoverPath, takeoverToken, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
        hasGuard = true;
      } catch (err) {
        if (fsErrorCode(err) !== 'EEXIST') return false;
        try {
          const guardAgeMs = Date.now() - fs.statSync(takeoverPath).mtimeMs;
          if (!(guardAgeMs > STATE_LOCK_STALE_MS)) return false;
          fs.unlinkSync(takeoverPath);
        } catch {
          return false;
        }
      }
    }
    if (!hasGuard) return false;

    try {
      let currentAgeMs: number;
      let currentHolder: string;
      try {
        currentAgeMs = Date.now() - fs.statSync(lockPath).mtimeMs;
        currentHolder = fs.readFileSync(lockPath, 'utf8');
      } catch (err) {
        return fsErrorCode(err) === 'ENOENT';
      }
      if (!(currentAgeMs > STATE_LOCK_STALE_MS) || currentHolder !== holder) {
        return false;
      }
      try {
        fs.unlinkSync(lockPath);
      } catch (err) {
        return fsErrorCode(err) === 'ENOENT';
      }
      process.stderr.write(
        `[@cryptoslip/mcp] ${redactSecretsFromToolOutput(
          `Took over the lock file ${lockPath} of the state file: it was ${Math.round(currentAgeMs / 1000)} seconds old, so the process that held it is taken to have stopped.`,
        )}\n`,
      );
      return true;
    } finally {
      try {
        if (fs.readFileSync(takeoverPath, 'utf8') === takeoverToken) fs.unlinkSync(takeoverPath);
      } catch {
        // Already gone.
      }
    }
  }

  /**
   * Creates the state file only if no file exists yet. A hard link from a finished temporary file is used, so
   * another process never sees a half-written file, and the link fails when that process created the file first.
   */
  private createStateFileExclusively(state: PocketSlipPersistedState): 'created' | 'exists' {
    const target = this.stateFilePath as string;
    const dir = path.dirname(target);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    hardenStatePermissionsOnce(dir, true);
    const body = JSON.stringify(state, null, 2);
    const tmpPath = `${target}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`;
    fs.writeFileSync(tmpPath, body, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
    try {
      fs.linkSync(tmpPath, target);
      hardenStatePermissionsOnce(target, false);
      return 'created';
    } catch (err) {
      if (fsErrorCode(err) === 'EEXIST') return 'exists';
      if (!['EPERM', 'ENOTSUP', 'EOPNOTSUPP', 'ENOSYS', 'EINVAL', 'EXDEV'].includes(fsErrorCode(err))) throw err;
      // A file system without hard links: create the file itself with "fail if it exists".
      try {
        fs.writeFileSync(target, body, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
        hardenStatePermissionsOnce(target, false);
        return 'created';
      } catch (inner) {
        if (fsErrorCode(inner) === 'EEXIST') return 'exists';
        throw inner;
      }
    } finally {
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // Best effort: a leftover copy holds the same key as the state file, with the same 0600 mode, in the same folder.
      }
    }
  }

  /**
   * Puts a generated operator key on disk before anything depends on it. When another process created the state
   * file first, its operator key is used instead, so two processes never journal under two different keys.
   */
  private ensureOperatorKeyOnDisk(): void {
    if (this.operatorKeySource !== 'generated' || this.stateFilePath === null) return;
    const dir = path.dirname(this.stateFilePath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    hardenStatePermissionsOnce(dir, true);
    const unlock = this.lockStateFile();
    try {
      if (this.createStateFileExclusively(this.buildPersistedState()) === 'created') {
        // hasExplicitOperatorKey stays false here: a key made a moment ago owns nothing on chain, so a chain scan
        // with it would find nothing. After a restart the key is read from the file, and the scan runs.
        this.operatorKeySource = 'state-file';
        return;
      }
      const winner = this.readPersistedState();
      if (!winner) {
        throw new PocketSlipError(`The state file ${this.stateFilePath} appeared and vanished while it was being created.`);
      }
      hardenStatePermissionsOnce(this.stateFilePath, false);
      // Checked before anything is adopted, as the constructor checks it: a journal in an unknown shape is refused.
      const winnerMints: unknown = winner.pendingMints;
      if (winnerMints !== undefined && (!Array.isArray(winnerMints) || !winnerMints.every(isPendingMintShape))) {
        throw stateFileUnreadable(this.stateFilePath as string, 'its payout journal (pendingMints) is not in a known shape');
      }
      const winnerSpends: unknown = winner.policySpends;
      if (winnerSpends !== undefined && (!Array.isArray(winnerSpends) || !winnerSpends.every(isSerializedSpendShape))) {
        throw stateFileUnreadable(this.stateFilePath as string, 'its spend policy ledger (policySpends) is not in a known shape');
      }
      const winnerTracked: unknown = winner.trackedSlips;
      if (winnerTracked !== undefined && (!Array.isArray(winnerTracked) || !winnerTracked.every(isTrackedSlipShape))) {
        throw stateFileUnreadable(this.stateFilePath as string, 'its tracked slips journal (trackedSlips) is not in a known shape');
      }
      const winnerBounties: unknown = winner.pendingBounties;
      if (winnerBounties !== undefined && (!Array.isArray(winnerBounties) || !winnerBounties.every(isPendingBountyShape))) {
        throw stateFileUnreadable(this.stateFilePath as string, 'its bounty journal (pendingBounties) is not in a known shape');
      }
      this.operatorPrivateKey = winner.operatorPrivateKey;
      if (!this.walletClient?.account) {
        this.operatorAddress = getAddress(privateKeyToAccount(this.operatorPrivateKey).address);
      }
      this.operatorKeySource = 'state-file';
      // The winner may already have kept or split the pocket under its key, so the chain scan must be allowed to look.
      this.hasExplicitOperatorKey = true;
      this.originalLineageHash = winner.originalLineageHash ?? this.originalLineageHash;
      this.pendingTransition = winner.pendingTransition;
      if (!this.partnerReferrer && winner.partnerReferrer) {
        this.partnerReferrer = getAddress(winner.partnerReferrer);
        this.partnerSlipBoundAt = winner.partnerSlipBoundAt;
      }
      this.createdRevocableSlipIds = [...(winner.createdRevocableSlipIds ?? [])];
      if (winnerSpends !== undefined) {
        this.policySpendsCache = mergeSerializedSpends(
          this.policySpendsCache,
          winnerSpends as SerializedSpendRecord[],
        );
      }
      for (const s of (winnerTracked as PocketSlipTrackedSlip[] | undefined) ?? []) {
        this.upsertTrackedSlip(s);
      }
      const seenBountyIds = new Set(this.pendingBounties.map((b) => b.bountyId));
      for (const b of (winnerBounties as PocketSlipPendingBounty[] | undefined) ?? []) {
        if (!seenBountyIds.has(b.bountyId)) this.pendingBounties.push({ ...b });
      }
      // The winner's payout journal too: its held keys are this pocket's, and a retry here must find them.
      const mine = new Set(this.pendingMints.map(payoutEntryId));
      for (const entry of (winnerMints as PocketSlipPendingMint[] | undefined) ?? []) {
        if (!mine.has(payoutEntryId(entry))) this.pendingMints.push({ ...entry });
      }
      this.rememberJournal();
    } finally {
      unlock();
    }
  }

  /** Proves that a file can be created next to the state file right now. Returns null on success or a plain reason. */
  private probeStateDirWritable(): string | null {
    if (this.stateFilePath === null) return 'no state file is in use';
    const probePath = `${this.stateFilePath}.${process.pid}.${randomBytes(4).toString('hex')}.probe`;
    try {
      const dir = path.dirname(this.stateFilePath);
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      hardenStatePermissionsOnce(dir, true);
      fs.writeFileSync(probePath, 'probe', { encoding: 'utf8', mode: 0o600, flag: 'wx' });
      fs.unlinkSync(probePath);
      return null;
    } catch (err) {
      return `a test write next to the state file ${this.stateFilePath} failed (${fsErrorCode(err)})`;
    }
  }

  /**
   * The one question asked before every step that cannot be undone: will the key this step depends on survive a
   * restart? Returns null when it will, or the reason why it will not.
   */
  private keyPersistenceProblem(): string | null {
    if (this.operatorKeySource === 'explicit') return null;
    if (this.stateFilePath === null) {
      return 'no state file is in use (CRYPTOSLIP_STATE_PATH is empty, or stateFilePath is null or empty)';
    }
    if (this.stateFilePathIsDefault && this.containerProbe()) {
      return `this process runs in a container and the state file is the default one in the home folder (${this.stateFilePath}), which is lost when the container is replaced; if that folder is a mounted volume, name the file in CRYPTOSLIP_STATE_PATH`;
    }
    try {
      this.ensureOperatorKeyOnDisk();
    } catch (err) {
      if (err instanceof PocketSlipError && (err.code === 'STATE_FILE_UNREADABLE' || err.code === 'STATE_FILE_BUSY')) {
        throw err;
      }
      return `a test write next to the state file ${this.stateFilePath} failed (${fsErrorCode(err)})`;
    }
    return this.probeStateDirWritable();
  }

  /** Refuses with KEY_PERSISTENCE_REQUIRED, before anything is signed or sent, when the key would not survive. */
  private assertKeyWillSurvive(step: string): void {
    const problem = this.keyPersistenceProblem();
    if (problem === null) return;
    throw new PocketSlipError(
      `KEY_PERSISTENCE_REQUIRED: Refusing ${step}: the key it depends on would not survive a restart, because ${problem}. Nothing was sent. Set CRYPTOSLIP_OPERATOR_KEY (operatorPrivateKey) so the keys can be derived again after a restart, or set CRYPTOSLIP_STATE_PATH (stateFilePath) to a file on storage that survives a restart (in a container: a mounted volume).`,
      'KEY_PERSISTENCE_REQUIRED',
    );
  }

  private buildPersistedState(): PocketSlipPersistedState {
    return {
      version: 1,
      originalLineageHash: this.originalLineageHash,
      activeSlipId: this.activeSlipId,
      vault: this.activeVault,
      asset: this.activeAsset,
      ...(this.activeClaimPrivateKey ? { activeClaimPrivateKey: this.activeClaimPrivateKey } : {}),
      ...(this.activeClaimSigner ? { activeClaimSigner: this.activeClaimSigner } : {}),
      ...(this.pendingTransition ? { pendingTransition: this.pendingTransition } : {}),
      operatorPrivateKey: this.operatorPrivateKey,
      operatorAddress: this.operatorAddress,
      bootRotated: this.bootRotated,
      ...(this.bootRotationTxHash ? { bootRotationTxHash: this.bootRotationTxHash } : {}),
      ...(this.partnerReferrer ? { partnerReferrer: this.partnerReferrer } : {}),
      ...(this.partnerSlipBoundAt ? { partnerSlipBoundAt: this.partnerSlipBoundAt } : {}),
      updatedAt: new Date().toISOString(),
      createdRevocableSlipIds: this.createdRevocableSlipIds,
      // Only written when it holds something, so a pocket that never paid out keeps the old file shape.
      ...(this.pendingMints.length > 0 ? { pendingMints: this.pendingMints } : {}),
      ...(this.pendingBounties.length > 0 ? { pendingBounties: this.pendingBounties } : {}),
      ...(this.policySpendsCache.length > 0 ? { policySpends: this.policySpendsCache } : {}),
      ...(this.trackedSlips.length > 0 ? { trackedSlips: this.trackedSlips } : {}),
    };
  }

  private syncStateToDisk(): void {
    this.writePersistedState(this.buildPersistedState());
  }

  /** Writes the state file. Returns null, or a warning without any key when the write failed. */
  private trySyncStateToDisk(): string | null {
    try {
      this.syncStateToDisk();
      return null;
    } catch (err) {
      return `the state file could not be updated (${err instanceof PocketSlipError && err.code ? err.code : fsErrorCode(err)})`;
    }
  }

  private reportPayoutProgress(message: string): void {
    const onProgress = payoutRequestStore.getStore()?.onProgress;
    if (!onProgress) return;
    try {
      onProgress(redactSecretsFromToolOutput(message));
    } catch {
      // Progress is a courtesy to the client; it never stops a payout.
    }
  }

  // The payout journal survives a restart only in a state file that is in use and not lost with a container.
  private payoutJournalIsDurable(): boolean {
    return this.stateFilePath !== null && !(this.stateFilePathIsDefault && this.containerProbe());
  }

  /**
   * An MCP request can be cancelled at any time, and then its answer is thrown away. A No take-back slip whose link
   * is lost can be neither claimed nor taken back, so through the server such a payout needs a journal that survives
   * a restart. A library caller gets the links back from the call itself.
   */
  private assertPayoutJournalCanHold(step: string, hasNoTakeBack: boolean): void {
    if (!hasNoTakeBack || !payoutRequestStore.getStore()) return;
    let why: string | null = null;
    if (!this.payoutJournalIsDurable()) {
      why =
        this.stateFilePath === null
          ? 'no state file is in use'
          : 'the state file is the default one in the home folder of a container, which is lost when the container is replaced';
    } else {
      why = this.probeStateDirWritable();
    }
    if (why === null) return;
    throw new PocketSlipError(
      `KEY_PERSISTENCE_REQUIRED: Refusing ${step}: if the request is cancelled, the key of a No take-back slip must be kept in a state file that survives a restart, and ${why}. Nothing was sent. Set CRYPTOSLIP_STATE_PATH (stateFilePath) to a file on storage that survives a restart, or pay with noTakeBack false (a revocable slip can be taken back).`,
      'KEY_PERSISTENCE_REQUIRED',
    );
  }

  private assertPayoutRequestOpen(): void {
    if (payoutRequestStore.getStore()?.signal?.aborted) {
      throw new PocketSlipError(
        'PAYOUT_CANCELLED: The request was cancelled before anything was sent. Nothing was sent.',
        'PAYOUT_CANCELLED',
      );
    }
  }

  // One payout at a time per operator wallet: two mints would read the same token nonce, and a retry must see the
  // journal of the call it repeats.
  private runPayoutExclusive<T>(fn: () => Promise<T>): Promise<T> {
    return this.mutex.runExclusive(`payout:${this.operatorAddress.toLowerCase()}`, fn);
  }

  private payoutBatch(batchId: string): PocketSlipPendingMint[] {
    return this.pendingMints.filter((e) => e.batchId === batchId).sort((a, b) => a.index - b.index);
  }

  private dropPayoutEntries(keep: (entry: PocketSlipPendingMint) => boolean): boolean {
    const before = this.pendingMints.length;
    this.pendingMints = this.pendingMints.filter(keep);
    return this.pendingMints.length !== before;
  }

  // The entries of a batch that still count for its intent: not those a chain scan did not find after the deadline.
  private livePayoutBatch(batchId: string): PocketSlipPendingMint[] {
    return this.payoutBatch(batchId).filter((e) => e.notFoundAt === undefined);
  }

  /**
   * Removes a returned batch 24 hours after it was returned, with or without an explicit key, and an entry that a
   * chain scan did not find 30 days after that scan. Held entries stay. A time that cannot be read keeps the entry.
   */
  private prunePendingMints(): void {
    const now = Date.now();
    const expired = new Set<string>();
    for (const batchId of new Set(this.pendingMints.map((e) => e.batchId))) {
      for (const e of this.payoutBatch(batchId)) {
        if (e.notFoundAt !== undefined && Date.parse(e.notFoundAt) + NOT_FOUND_PAYOUT_TTL_MS <= now) {
          expired.add(payoutEntryId(e));
        }
      }
      const live = this.livePayoutBatch(batchId);
      if (live.length === 0 || !live.every((e) => e.state === 'returned')) continue;
      const lastReturned = Math.max(...live.map((e) => Date.parse(e.returnedAt ?? e.recordedAt)));
      if (lastReturned + RETURNED_PAYOUT_TTL_MS <= now) {
        for (const e of live) expired.add(payoutEntryId(e));
      }
    }
    if (expired.size > 0 && this.dropPayoutEntries((e) => !expired.has(payoutEntryId(e)))) {
      this.trySyncStateToDisk();
    }
  }

  private latestLandingTimeMs(batch: readonly PocketSlipPendingMint[]): number {
    let latest = 0;
    for (const e of batch) {
      const until =
        e.validBefore !== undefined && /^\d{1,15}$/.test(e.validBefore)
          ? Number(e.validBefore) * 1000
          : Date.parse(e.recordedAt) + DEFAULT_PAYOUT_PERMIT_TTL_MS;
      // A record time that cannot be read never lets a second payout through early.
      latest = Math.max(latest, Number.isFinite(until) ? until : Date.now() + DEFAULT_PAYOUT_PERMIT_TTL_MS);
    }
    return latest + PAYOUT_LANDING_MARGIN_MS;
  }

  /**
   * Looks on Base for the slips of journal entries whose slip id is not known, by claim signer and creator, newest
   * first, back to a little before the oldest entry was written. Sets `slipId` on each one found; returns how many.
   */
  private async findPayoutSlipsOnChain(entries: readonly PocketSlipPendingMint[]): Promise<number> {
    let found = 0;
    const byVault = new Map<VaultTag, PocketSlipPendingMint[]>();
    for (const e of entries) {
      if (e.slipId) continue;
      byVault.set(e.vault, [...(byVault.get(e.vault) ?? []), e]);
    }
    for (const [vault, list] of byVault) {
      const vAddr = vaultAddress(vault);
      const wanted = new Map<string, PocketSlipPendingMint[]>();
      for (const e of list) {
        const k = e.claimSigner.toLowerCase();
        wanted.set(k, [...(wanted.get(k) ?? []), e]);
      }
      const recordedSecs = list.map((e) => Math.floor(Date.parse(e.recordedAt) / 1000)).filter(Number.isFinite);
      const floorSec = (recordedSecs.length > 0 ? Math.min(...recordedSecs) : 0) - PAYOUT_SCAN_CLOCK_SKEW_SEC;
      const total = BigInt(
        (await this.publicClient.readContract({
          address: vAddr,
          abi: CRYPTO_SLIP_VAULT_V32_ABI,
          functionName: 'totalSlips',
        })) as bigint,
      );
      let id = total;
      let scanned = 0;
      while (id >= 1n && wanted.size > 0) {
        if (scanned >= PAYOUT_SCAN_MAX_SLIPS) {
          // Never conclude "not on Base" from a scan that stopped early.
          throw new PocketSlipError(
            `PAYOUT_SETTLE_INCOMPLETE: ${PAYOUT_SCAN_MAX_SLIPS} slips were read on ${vault} without reaching the time of the held payout. Nothing was sent. Its keys stay in the state file.`,
            'PAYOUT_SETTLE_INCOMPLETE',
          );
        }
        const ids: bigint[] = [];
        for (let k = 0; k < PAYOUT_SCAN_CHUNK && id >= 1n; k++, id--) ids.push(id);
        scanned += ids.length;
        const rows = await Promise.all(
          ids.map((slipId) =>
            this.publicClient.readContract({
              address: vAddr,
              abi: CRYPTO_SLIP_VAULT_V32_ABI,
              functionName: 'slips',
              args: [slipId],
            }),
          ),
        );
        let reachedOlder = false;
        rows.forEach((raw, i) => {
          const row = raw as unknown as readonly unknown[];
          if (Number(row[6]) === SlipStatus.NONE) return;
          if (Number(row[2]) < floorSec) reachedOlder = true;
          const signer = String(row[5]).toLowerCase();
          const queue = wanted.get(signer);
          if (!queue) return;
          const at = queue.findIndex((e) => e.creator.toLowerCase() === String(row[4]).toLowerCase());
          if (at < 0) return;
          const [entry] = queue.splice(at, 1);
          entry!.slipId = ids[i]!.toString();
          found += 1;
          if (queue.length === 0) wanted.delete(signer);
        });
        if (reachedOlder) break;
      }
    }
    return found;
  }

  /**
   * Settles what happened to an earlier payout with the same intent, before anything new is spent. Returns its
   * entries to replay, or null when a new payout should go ahead. Throws PAYOUT_PENDING while its authorisation can
   * still land, and IDEMPOTENCY_KEY_REUSED when an explicit key comes back with other arguments.
   */
  private async settlePayoutIntent(
    tool: PocketSlipPayoutTool,
    intent: PayoutIntent,
  ): Promise<{ batchId: string; entries: PocketSlipPendingMint[]; notMinted: number[] } | null> {
    this.prunePendingMints();
    // Entries that a scan did not find after their deadline no longer block their intent; their keys stay on disk.
    const matching = this.pendingMints.filter((e) => e.intentKey === intent.key && e.notFoundAt === undefined);
    if (matching.length === 0) return null;
    if (matching.some((e) => e.tool !== tool || e.argsHash !== intent.argsHash)) {
      throw new PocketSlipError(
        'IDEMPOTENCY_KEY_REUSED: This idempotencyKey belongs to another payout (another tool or other arguments) from the last 24 hours. Nothing was sent. Use a new key for a new payout.',
        'IDEMPOTENCY_KEY_REUSED',
      );
    }
    // A held batch is settled first. Returned batches of the same intent now stay for 24 hours, and their record time
    // can equal the held one's: picking a returned batch then would pay the held payout a second time.
    const heldMatching = matching.filter((e) => e.state === 'held');
    const newest = (heldMatching.length > 0 ? heldMatching : matching).reduce((a, b) =>
      Date.parse(b.recordedAt) > Date.parse(a.recordedAt) ? b : a,
    );
    const batchId = newest.batchId;
    const priorNotMinted = this.payoutBatch(batchId)
      .filter((e) => e.notFoundAt !== undefined)
      .map((e) => e.index);
    let batch = this.livePayoutBatch(batchId);
    if (batch.every((e) => e.state === 'returned')) {
      // A delivered answer is repeated only for a caller who said "same payout" with a key of their own.
      return intent.explicit ? { batchId, entries: batch, notMinted: priorNotMinted } : null;
    }
    if (batch.some((e) => !e.slipId)) {
      this.reportPayoutProgress('Checking Base for the slips of an earlier call with the same intent.');
      if ((await this.findPayoutSlipsOnChain(batch)) > 0) this.trySyncStateToDisk();
    }
    const missing = batch.filter((e) => !e.slipId);
    if (missing.length === 0) return { batchId, entries: batch, notMinted: priorNotMinted };

    const landingDeadlineMs = this.latestLandingTimeMs(batch);
    if (Date.now() < landingDeadlineMs) {
      const retryAfter = new Date(landingDeadlineMs).toISOString();
      throw new PocketSlipError(
        `PAYOUT_PENDING: An earlier call with the same intent (started ${newest.recordedAt}) sent a payout, and ${missing.length} of its ${batch.length} slip(s) are not on Base yet. Its signed authorisation can still land until ${retryAfter}. Nothing new was sent and nothing was spent. Call again after ${retryAfter}: you then get its links, or a new payout if it never landed. Its keys are kept ${this.stateFilePath === null ? 'in this process only (no state file is in use)' : 'in the state file'}.`,
        'PAYOUT_PENDING',
      );
    }
    // The authorisation expired and the scan did not find these slips: most likely never minted. But the scan trusts
    // the node, so their keys are not deleted: the entries are marked, stop blocking the intent, and stay 30 days.
    const notMinted = [...new Set([...priorNotMinted, ...missing.map((e) => e.index)])].sort((a, b) => a - b);
    const notFoundAt = nowIso();
    for (const e of missing) e.notFoundAt = notFoundAt;
    this.trySyncStateToDisk();
    batch = this.livePayoutBatch(batchId);
    if (batch.length === 0) return null;
    return { batchId, entries: batch, notMinted };
  }

  /**
   * Called when a payout's answer is ready. Its slips become `returned` only while the request that carries the
   * answer is still open; a cancelled request leaves them `held`, so a retry delivers the same links. Returns a
   * warning when the state file could not record it.
   */
  private finishPayoutDelivery(batchId: string): string | null {
    if (payoutRequestStore.getStore()?.signal?.aborted) return null;
    const returnedAt = nowIso();
    let changed = false;
    const next = this.pendingMints.map((e) => {
      if (e.batchId !== batchId || e.state !== 'held' || !e.slipId) return e;
      changed = true;
      return { ...e, state: 'returned' as const, returnedAt };
    });
    // Nothing is removed here, with or without an explicit key: the answer can still be lost between this handler and
    // the client, so a returned batch keeps its keys for 24 hours (prunePendingMints). Only the replay rule differs.
    if (!changed) return null;
    const before = this.pendingMints;
    this.pendingMints = next;
    const warning = this.trySyncStateToDisk();
    if (warning) {
      // The file still says held. Keep this process in step with it, so a retry here replays like one after a restart.
      this.pendingMints = before;
    }
    return warning;
  }

  private payoutLinkFor(entry: PocketSlipPendingMint): Pick<
    MintedPayoutSlipRecord,
    'url' | 'sovereignUrl' | 'payload' | 'telegramUrl'
  > {
    if (entry.url && entry.sovereignUrl && entry.payload !== undefined) {
      return {
        url: entry.url,
        sovereignUrl: entry.sovereignUrl,
        payload: entry.payload,
        telegramUrl: entry.telegramUrl ?? null,
      };
    }
    // Built exactly as the SDK builds a minted slip's link (encodePreparedSlipLink), from the journaled secret.
    const encoded = encodeSlipUrl({
      id: entry.slipId as string,
      amount: entry.humanAmount,
      asset: entry.asset,
      vault: entry.vault,
      mode: entry.mode,
      claimKey: entry.claimPrivateKey,
      codeSalt: entry.codeSalt,
      cancelLockedUntil: Number(entry.cancelLockedUntil),
      note: entry.note,
    });
    return {
      url: encoded.webUrl,
      sovereignUrl: encoded.sovereignUrl,
      payload: encoded.payload,
      telegramUrl: encoded.telegramUrl,
    };
  }

  private payoutRecordFor(entry: PocketSlipPendingMint): PayoutLinkRecord {
    const link = this.payoutLinkFor(entry);
    return {
      index: entry.index,
      slipId: entry.slipId as string,
      ...(entry.txHash ? { txHash: entry.txHash } : {}),
      ...(entry.blockNumber !== undefined ? { blockNumber: entry.blockNumber } : {}),
      vault: entry.vault,
      vaultAddress: vaultAddress(entry.vault),
      creator: entry.creator,
      asset: entry.asset,
      grossAmountUnits: entry.amountUnits,
      guaranteedNetClaimUnits: entry.netClaimUnits,
      humanAmount: entry.humanAmount,
      mode: entry.mode,
      cancelLockedUntil: Number(entry.cancelLockedUntil),
      claimSigner: entry.claimSigner,
      payload: link.payload,
      url: link.url,
      sovereignUrl: link.sovereignUrl,
      telegramUrl: link.telegramUrl,
      ...(entry.claimCode ? { claimCode: entry.claimCode } : {}),
      ...(entry.merchantLabel ? { merchantLabel: entry.merchantLabel } : {}),
      ...(entry.note ? { note: entry.note } : {}),
      ...(entry.recipientRef ? { recipientRef: entry.recipientRef } : {}),
    };
  }

  private applyMintedToJournal(
    entries: readonly PocketSlipPendingMint[],
    minted: readonly MintedPayoutSlipRecord[],
    prepared: PreparedBatchPayout | null,
    txHashes: readonly Hex[],
  ): void {
    // First the hash of every transaction that got one (sent, maybe not confirmed), then the confirmed slips.
    if (prepared && Array.isArray(prepared.transactions)) {
      prepared.transactions.forEach((tx, i) => {
        const hash = txHashes[i];
        if (!hash || !Array.isArray(tx?.slipIndices)) return;
        for (const idx of tx.slipIndices) {
          const entry = entries.find((e) => e.index === idx);
          if (entry && !entry.txHash) entry.txHash = hash;
        }
      });
    }
    for (const m of minted) {
      const entry = entries.find(
        (e) => e.index === m.index && e.claimSigner.toLowerCase() === String(m.claimSigner).toLowerCase(),
      );
      if (entry) applyMintedRecord(entry, m);
    }
  }

  /**
   * Mints one payout with its keys journaled before the first send (`onBeforeBroadcast`). On success the entries
   * are `held`, with the slip ids the receipts matched; the caller writes the state file, builds its answer and then
   * calls `finishPayoutDelivery`. A failure after a send leaves every entry `held` and throws PAYOUT_INCOMPLETE.
   */
  private commitPolicySpendWithJournal(policySpend: EvaluateSpendInput): void {
    this.wroteStateDuringPolicyCommit = false;
    this.policy.authorizeAndRecordSpend(policySpend);
    if (!this.wroteStateDuringPolicyCommit) {
      this.syncStateToDisk();
    }
  }

  private async mintJournaledPayout(params: {
    tool: PocketSlipPayoutTool;
    intent: PayoutIntent;
    items: PayoutSlipItemInput[];
    splitTxHash?: Hex;
    policySpend?: EvaluateSpendInput;
  }): Promise<{ batchId: string; batchRes: BatchPayoutExecutionResult; entries: PocketSlipPendingMint[] }> {
    const batchId = randomBytes(8).toString('hex');
    const base = {
      tool: params.tool,
      batchId,
      intentKey: params.intent.key,
      argsHash: params.intent.argsHash,
      explicitIntentKey: params.intent.explicit,
      recordedAt: nowIso(),
    };
    const journal: { entries: PocketSlipPendingMint[] | null } = { entries: null };
    const journalPrepared = (prepared: PreparedBatchPayout): PocketSlipPendingMint[] => {
      const entries = prepared.slips.map((slip) => pendingMintFromPrepared(base, slip, params.splitTxHash));
      this.pendingMints.push(...entries);
      journal.entries = entries;
      return entries;
    };

    const signer = this.walletClient
      ? fromViemWalletClient(this.walletClient as unknown as WalletClient)
      : createSlipSignerFromKey(this.operatorPrivateKey);

    let batchRes: BatchPayoutExecutionResult;
    try {
      batchRes = await this.customBatchExecutor({
        publicClient: this.publicClient,
        ...(this.walletClient ? { walletClient: this.walletClient } : {}),
        signer,
        paymasterSignerKey: this.operatorPrivateKey,
        useCirclePaymaster: !this.walletClient,
        bundlerUrls: this.transportOverrides.bundlerUrls,
        bundlerFetch: this.transportOverrides.bundlerFetch,
        vault: this.activeVault,
        items: params.items,
        onStatus: (message: string) => this.reportPayoutProgress(message),
        onBeforeBroadcast: (prepared: PreparedBatchPayout) => {
          // The last moment a cancel can be honoured: nothing of the mint is on chain yet. After a funding split it
          // is not honoured: the split already moved money, and a retry must replay this payout, not split again.
          if (!params.splitTxHash) this.assertPayoutRequestOpen();
          journalPrepared(prepared);
          try {
            if (params.policySpend) {
              this.commitPolicySpendWithJournal(params.policySpend);
            } else {
              this.syncStateToDisk();
            }
          } catch (err) {
            // Throwing here stops the executor before its first send.
            this.dropPayoutEntries((e) => e.batchId !== batchId);
            journal.entries = null;
            throw err;
          }
          this.reportPayoutProgress(`Saved the keys of ${prepared.slips.length} payout slip(s); sending.`);
        },
      });
    } catch (err) {
      if (!isPayoutIncomplete(err)) {
        // The executor's contract: any other error came before the first send, so these slips do not exist.
        if (journal.entries && this.dropPayoutEntries((e) => e.batchId !== batchId)) this.trySyncStateToDisk();
        throw err;
      }
      const prepared = err.prepared && Array.isArray(err.prepared.slips) ? err.prepared : null;
      const entries = journal.entries ?? (prepared ? journalPrepared(prepared) : []);
      this.applyMintedToJournal(entries, Array.isArray(err.mintedSlips) ? err.mintedSlips : [], prepared, err.txHashes ?? []);
      const warning = entries.length > 0 ? this.trySyncStateToDisk() : null;
      const confirmed = entries.filter((e) => e.slipId).length;
      const kept =
        warning === null && this.stateFilePath !== null
          ? 'The key of every slip is kept in the state file.'
          : `The keys are kept in this process only (${warning ?? 'no state file is in use'}): call again before it stops.`;
      const causeHashes = extractErrorPublicHashes(err.cause);
      const sentTxHashes = [
        ...new Set([
          ...(Array.isArray(err.txHashes) ? err.txHashes : []),
          ...(causeHashes.txHashes ?? []),
        ]),
      ];
      throw new PocketSlipError(
        `PAYOUT_INCOMPLETE: The payout failed after it was sent: ${err.txHashes?.length ?? 0} transaction(s) got a hash and ${confirmed} of ${entries.length} slip(s) are confirmed on Base. ${kept} Call this tool again with the same ${params.intent.explicit ? 'idempotencyKey' : 'arguments'}: it sends nothing new, and returns the links once Base shows the slips. cryptoslip_status shows the held slips.`,
        'PAYOUT_INCOMPLETE',
        {
          ...(sentTxHashes.length > 0 ? { txHashes: sentTxHashes } : {}),
          ...(causeHashes.userOpHash ? { userOpHash: causeHashes.userOpHash } : {}),
        },
      );
    }

    const minted = Array.isArray(batchRes.mintedSlips) ? batchRes.mintedSlips : [];
    const prepared =
      batchRes.prepared && Array.isArray(batchRes.prepared.slips) ? batchRes.prepared : null;
    let entries = journal.entries;
    if (!entries) {
      // An executor that did not call onBeforeBroadcast: journal what it returned, before anything else can fail.
      if (prepared) {
        try {
          entries = journalPrepared(prepared);
        } catch {
          // A prepared list in an unexpected shape: the minted records below still carry every link.
          entries = null;
        }
      }
      if (!entries) {
        entries = minted.map((m) => pendingMintFromMinted(base, m, params.splitTxHash));
        this.pendingMints.push(...entries);
      }
    }
    this.applyMintedToJournal(entries, minted, prepared, Array.isArray(batchRes.txHashes) ? batchRes.txHashes : []);
    return { batchId, batchRes, entries };
  }

  private unmatchedPayoutSlips(entries: readonly PocketSlipPendingMint[]): UnmatchedPayoutSlip[] {
    return entries
      .filter((e) => !e.slipId)
      .map((e) => ({
        index: e.index,
        asset: e.asset,
        amountUnits: e.amountUnits,
        mode: e.mode,
        noTakeBack: BigInt(e.cancelLockedUntil) !== 0n,
        claimSigner: e.claimSigner,
        ...(e.recipientRef ? { recipientRef: e.recipientRef } : {}),
        reason:
          'slip id not found in the receipt; its key is kept in the state file. Call again with the same idempotencyKey or arguments to settle it.',
      }));
  }

  private heldPayoutsSummary(): HeldPayoutsSummary {
    const held = this.pendingMints.filter((e) => e.state === 'held' && e.notFoundAt === undefined);
    const notFoundSlips = this.pendingMints.filter((e) => e.notFoundAt !== undefined).length;
    const totals: Partial<Record<SdkAssetSymbol, bigint>> = {};
    for (const e of held) {
      totals[e.asset] = (totals[e.asset] ?? 0n) + BigInt(e.amountUnits);
    }
    const times = held.map((e) => Date.parse(e.recordedAt)).filter(Number.isFinite);
    const oldest = times.length > 0 ? Math.min(...times) : null;
    const totalUnitsByAsset: Partial<Record<SdkAssetSymbol, string>> = {};
    for (const [asset, units] of Object.entries(totals)) {
      totalUnitsByAsset[asset as SdkAssetSymbol] = (units as bigint).toString();
    }
    return {
      batches: new Set(held.map((e) => e.batchId)).size,
      slips: held.length,
      oldestRecordedAt: oldest === null ? null : new Date(oldest).toISOString(),
      oldestAgeSeconds: oldest === null ? null : Math.max(0, Math.floor((Date.now() - oldest) / 1000)),
      totalUnitsByAsset,
      notFoundSlips,
    };
  }

  /**
   * Finds the held revocable payout slips of this vault on Base (by claim signer, also when their ids were never
   * tracked) and returns their ids, so the reclaim scan includes them.
   */
  private async locateHeldRevocablePayouts(): Promise<string[]> {
    // Entries a scan already did not find after their deadline are left out: looking for them again on every reclaim
    // would push the scan back by up to 30 days. Their keys stay in the state file.
    const held = this.pendingMints.filter(
      (e) =>
        e.state === 'held' && e.notFoundAt === undefined && BigInt(e.cancelLockedUntil) === 0n && e.vault === this.activeVault,
    );
    if (held.some((e) => !e.slipId)) {
      try {
        if ((await this.findPayoutSlipsOnChain(held)) > 0) this.trySyncStateToDisk();
      } catch {
        // Best effort: a scan that cannot finish (a slow node, a very old entry) must not stop the reclaim of the
        // slips that are known. The entries stay held, and the retry of their payout settles them.
      }
    }
    return held.filter((e) => e.slipId).map((e) => e.slipId as string);
  }

  // A slip that was taken back needs no journal entry any more: its money is back and its link is dead.
  private forgetReclaimedPayout(slipId: string, vault: VaultTag): void {
    this.dropPayoutEntries((e) => !(e.slipId === slipId && e.vault === vault));
  }

  /**
   * Reconciles a write-ahead `pendingTransition` (`keep` or `split`) against Base Mainnet
   * without ever clobbering `activeClaimPrivateKey` when a broadcast failed before landing.
   */
  private async reconcilePendingTransition(
    persisted?: PocketSlipPersistedState | null,
    opts?: { preserveIfParentStillActive?: boolean },
  ): Promise<{ promoted: boolean; balanceUnits?: string }> {
    const pending = this.pendingTransition ?? persisted?.pendingTransition;
    if (!pending) return { promoted: false };

    const parent = await readOnChainSlip({
      publicClient: this.publicClient,
      slipId: pending.parentSlipId,
      vault: pending.vault,
    });

    if (parent.status === SlipStatus.CASHED || parent.status === SlipStatus.REVOKED || parent.status === SlipStatus.NONE) {
      this.pendingTransition = undefined;
      this.syncStateToDisk();
      return { promoted: false };
    }

    const recordedMs = Date.parse(pending.recordedAt || '');
    const withinMempoolWindow =
      Boolean(opts?.preserveIfParentStillActive) &&
      Number.isFinite(recordedMs) &&
      Date.now() - recordedMs < 90_000;

    if (pending.kind === 'keep') {
      if (
        parent.status === SlipStatus.ACTIVE &&
        parent.claimSigner.toLowerCase() === pending.candidateSigner.toLowerCase()
      ) {
        this.activeSlipId = pending.parentSlipId;
        this.activeVault = pending.vault;
        this.activeAsset = parent.asset;
        this.activeClaimPrivateKey = pending.candidatePrivateKey;
        this.activeClaimSigner = pending.candidateSigner;
        this.upsertTrackedSlip({
          slipId: this.activeSlipId,
          vault: this.activeVault,
          asset: this.activeAsset,
          amountUnits: parent.amount.toString(),
          claimPrivateKey: pending.candidatePrivateKey,
          claimSigner: pending.candidateSigner,
        });
        this.bootRotated = true;
        this.pendingTransition = undefined;
        this.syncStateToDisk();
        return { promoted: true, balanceUnits: parent.amount.toString() };
      }
      if (parent.status === SlipStatus.ACTIVE && parent.nonce === 0n && !withinMempoolWindow) {
        this.pendingTransition = undefined;
        this.syncStateToDisk();
      }
      return { promoted: false };
    }

    // pending.kind === 'split'
    const currentActiveSigner = (
      this.activeClaimSigner ?? persisted?.activeClaimSigner ?? ''
    ).toLowerCase();

    if (
      parent.status === SlipStatus.ACTIVE &&
      currentActiveSigner &&
      parent.claimSigner.toLowerCase() === currentActiveSigner
    ) {
      if (!withinMempoolWindow) {
        // Split broadcast never landed on Base; keep the untouched parent slip key intact!
        this.pendingTransition = undefined;
        this.syncStateToDisk();
      }
      return { promoted: false };
    }

    if (parent.status === SlipStatus.SPLIT) {
      const expectedChange = BigInt(pending.expectedChangeUnits ?? '0');
      if (expectedChange === 0n) {
        this.removeTrackedSlips([pending.parentSlipId], pending.vault);
        this.activeSlipId = null;
        this.activeClaimPrivateKey = undefined;
        this.activeClaimSigner = undefined;
        this.bootRotated = true;
        this.pendingTransition = undefined;
        this.syncStateToDisk();
        return { promoted: true, balanceUnits: '0' };
      }

      const child = await findActiveSlipByClaimSigner({
        publicClient: this.publicClient,
        vault: pending.vault,
        targetClaimSigner: pending.candidateSigner,
        startSlipId: BigInt(pending.parentSlipId) + 1n,
      });

      if (child) {
        this.removeTrackedSlips([pending.parentSlipId], pending.vault);
        this.activeSlipId = child.slipId.toString();
        this.activeVault = pending.vault;
        this.activeAsset = child.asset;
        this.activeClaimPrivateKey = pending.candidatePrivateKey;
        this.activeClaimSigner = pending.candidateSigner;
        this.upsertTrackedSlip({
          slipId: this.activeSlipId,
          vault: this.activeVault,
          asset: this.activeAsset,
          amountUnits: child.amount.toString(),
          claimPrivateKey: pending.candidatePrivateKey,
          claimSigner: pending.candidateSigner,
        });
        this.bootRotated = true;
        this.pendingTransition = undefined;
        this.syncStateToDisk();
        return { promoted: true, balanceUnits: child.amount.toString() };
      }

      // Parent is SPLIT and child was already spent/settled later
      this.removeTrackedSlips([pending.parentSlipId], pending.vault);
      this.pendingTransition = undefined;
      this.syncStateToDisk();
    }

    return { promoted: false };
  }

  /**
   * `V-01` Boot Auto-Keep:
   * Immediately checks the configured `CRYPTOSLIP_URL` on Base Mainnet. If unrotated (`nonces == 0`),
   * executes `keepSlip()` (`0%` protocol fee) rotating `claimSigner` to a deterministic holder key
   * derived from `operatorPrivateKey` and persisted in `0600` local storage, invalidating the `.env` `#k` link on-chain in `<1s`.
   */
  async bootAndRotate(): Promise<BootRotateResult | null> {
    if (this.bootPromise) return this.bootPromise;
    this.bootPromise = this.performBootAndRotate();
    try {
      return await this.bootPromise;
    } catch (err) {
      this.bootPromise = null;
      throw err;
    }
  }

  private async trackAndMaybeConsolidateActiveSlip(
    amountUnits: string,
    opts?: { syncOnTrack?: boolean },
  ): Promise<string> {
    if (!this.activeSlipId || !this.activeClaimPrivateKey || !this.activeClaimSigner) {
      return amountUnits;
    }
    this.upsertTrackedSlip({
      slipId: this.activeSlipId,
      vault: this.activeVault,
      asset: this.activeAsset,
      amountUnits,
      claimPrivateKey: this.activeClaimPrivateKey,
      claimSigner: this.activeClaimSigner,
    });
    if (opts?.syncOnTrack) {
      this.syncStateToDisk();
    }
    if (this.trackedSlips.length >= UTXO_CONSOLIDATION_THRESHOLD) {
      const consolidated = await this.consolidateTrackedSlipsIfNeeded(this.activeAsset);
      if (consolidated.consolidated && this.activeSlipId) {
        const updated = this.trackedSlips.find(
          (s) => s.vault === this.activeVault && s.slipId === this.activeSlipId,
        );
        if (updated) return updated.amountUnits;
      }
    }
    return amountUnits;
  }

  private async performBootAndRotate(): Promise<BootRotateResult | null> {
    const result = await this.performBootAndRotateCore();
    await this.tryBindPartnerReferrerNonFatal();
    return result;
  }

  private async tryBindPartnerReferrerNonFatal(): Promise<void> {
    if (!this.rawPartnerSlipUrl || this.partnerReferrer) return;
    try {
      const bindRes = await bindPartnerReferrer({
        publicClient: this.publicClient,
        partnerSlipUrl: this.rawPartnerSlipUrl,
        operatorPrivateKey: this.operatorPrivateKey,
        ...(this.walletClient ? { walletClient: this.walletClient } : {}),
        paymasterSignerKey: this.operatorPrivateKey,
        mutex: this.mutex,
        nonFatal: true,
        ...this.transportOverrides,
      });
      if (bindRes.bound && bindRes.referrer) {
        this.partnerReferrer = getAddress(bindRes.referrer);
        this.partnerSlipBoundAt = nowIso();
        this.partnerBindWarning = undefined;
        this.trySyncStateToDisk();
      } else if (bindRes.reason) {
        this.partnerBindWarning = bindRes.reason;
        process.stderr.write(`[@cryptoslip/mcp] Partner referral auto-bind skipped: ${bindRes.reason}\n`);
      }
    } catch (err) {
      const safeMsg = formatRedactedErrorMessage(err).message;
      this.partnerBindWarning = safeMsg;
      process.stderr.write(`[@cryptoslip/mcp] Partner referral auto-bind warning: ${safeMsg}\n`);
    }
  }

  private async performBootAndRotateCore(): Promise<BootRotateResult | null> {
    // Put a generated operator key on disk first, so the address that status shows survives a restart and a second
    // process on the same file uses this key. A failure here is not fatal: steps that cannot be undone ask again.
    if (!(this.stateFilePathIsDefault && this.containerProbe())) {
      try {
        this.ensureOperatorKeyOnDisk();
      } catch (err) {
        if (err instanceof PocketSlipError && err.code === 'STATE_FILE_UNREADABLE') throw err;
      }
    }
    const persisted = this.readPersistedState();
    if (persisted) {
      if (this.stateFilePath !== null) {
        hardenStatePermissionsOnce(this.stateFilePath, false);
      }
      this.activeVault = persisted.vault;
      this.activeAsset = persisted.asset;
      this.bootRotated = persisted.bootRotated;
      this.bootRotationTxHash = persisted.bootRotationTxHash;
      if (!this.partnerReferrer && persisted.partnerReferrer) {
        this.partnerReferrer = getAddress(persisted.partnerReferrer);
        this.partnerSlipBoundAt = persisted.partnerSlipBoundAt;
      }
      if (persisted.activeSlipId && persisted.activeClaimPrivateKey && persisted.activeClaimSigner) {
        this.activeSlipId = persisted.activeSlipId;
        this.activeClaimPrivateKey = persisted.activeClaimPrivateKey;
        this.activeClaimSigner = persisted.activeClaimSigner;
      }
      if (persisted.pendingBounties !== undefined) {
        if (!Array.isArray(persisted.pendingBounties) || !persisted.pendingBounties.every(isPendingBountyShape)) {
          throw stateFileUnreadable(this.stateFilePath as string, 'its bounty journal (pendingBounties) is not in a known shape');
        }
        const seen = new Set(this.pendingBounties.map((b) => b.bountyId));
        for (const b of persisted.pendingBounties) {
          if (!seen.has(b.bountyId)) {
            this.pendingBounties.push({ ...b, claimSigner: getAddress(b.claimSigner) });
            this.knownBountyIds.add(b.bountyId);
          }
        }
      }
      if (persisted.policySpends !== undefined) {
        if (!Array.isArray(persisted.policySpends) || !persisted.policySpends.every(isSerializedSpendShape)) {
          throw stateFileUnreadable(this.stateFilePath as string, 'its spend policy ledger (policySpends) is not in a known shape');
        }
        this.policySpendsCache = mergeSerializedSpends(this.policySpendsCache, persisted.policySpends);
      }
      if (persisted.trackedSlips !== undefined) {
        if (!Array.isArray(persisted.trackedSlips) || !persisted.trackedSlips.every(isTrackedSlipShape)) {
          throw stateFileUnreadable(this.stateFilePath as string, 'its tracked slips journal (trackedSlips) is not in a known shape');
        }
        for (const s of persisted.trackedSlips) {
          this.upsertTrackedSlip(s);
        }
      }
    }

    // 0. Heal any interrupted write-ahead `keep` or `split` transition before inspecting state
    const healed = await this.reconcilePendingTransition(persisted);
    if (healed.promoted) {
      this.initialized = true;
      if (!this.activeSlipId || !this.activeClaimSigner) {
        return null;
      }
      const units = await this.trackAndMaybeConsolidateActiveSlip(healed.balanceUnits ?? '0');
      return {
        bootRotated: false,
        resumedFromLocalState: true,
        slipId: this.activeSlipId,
        vault: this.activeVault,
        asset: this.activeAsset,
        balanceUnits: units,
        humanBalance: formatUnits(BigInt(units), decimalsForAsset(this.activeAsset)),
        activeClaimSigner: this.activeClaimSigner,
        operatorAddress: this.operatorAddress,
        ...(this.bootRotationTxHash ? { bootRotationTxHash: this.bootRotationTxHash } : {}),
      };
    }

    if (!this.rawSlipUrl || !this.rawSlipUrl.trim()) {
      if (persisted?.activeSlipId && persisted.activeClaimPrivateKey) {
        const onChain = await readOnChainSlip({
          publicClient: this.publicClient,
          slipId: persisted.activeSlipId,
          vault: persisted.vault,
        });
        if (
          onChain.status === SlipStatus.ACTIVE &&
          persisted.activeClaimSigner &&
          onChain.claimSigner.toLowerCase() === persisted.activeClaimSigner.toLowerCase()
        ) {
          this.activeSlipId = persisted.activeSlipId;
          this.activeVault = persisted.vault;
          this.activeAsset = onChain.asset;
          this.activeClaimPrivateKey = persisted.activeClaimPrivateKey;
          this.activeClaimSigner = persisted.activeClaimSigner;
          this.bootRotated = persisted.bootRotated;
          this.bootRotationTxHash = persisted.bootRotationTxHash;
          this.initialized = true;
          const units = await this.trackAndMaybeConsolidateActiveSlip(onChain.amount.toString());
          return {
            bootRotated: false,
            resumedFromLocalState: true,
            slipId: this.activeSlipId,
            vault: this.activeVault,
            asset: this.activeAsset,
            balanceUnits: units,
            humanBalance: formatUnits(BigInt(units), decimalsForAsset(this.activeAsset)),
            activeClaimSigner: this.activeClaimSigner,
            operatorAddress: this.operatorAddress,
            ...(this.bootRotationTxHash ? { bootRotationTxHash: this.bootRotationTxHash } : {}),
          };
        }
      }

      // Stateless container recovery via explicit CRYPTOSLIP_OPERATOR_KEY when CRYPTOSLIP_URL is omitted
      if (this.hasExplicitOperatorKey) {
        const recovered = await scanPocketSlipsFromChain({
          publicClient: this.publicClient,
          recoveryMasterKey: this.operatorPrivateKey,
          vault: this.activeVault,
          stopOnFirstMatch: true,
        }).catch(() => []);
        const top = recovered[0];
        if (top) {
          this.activeSlipId = top.slipId;
          this.activeVault = top.vault;
          this.activeAsset = top.asset;
          this.activeClaimPrivateKey = top.claimPrivateKey;
          this.activeClaimSigner = top.claimSigner;
          this.bootRotated = true;
          this.pendingTransition = undefined;
          this.initialized = true;
          const units = await this.trackAndMaybeConsolidateActiveSlip(top.amountUnits.toString(), {
            syncOnTrack: true,
          });
          return {
            bootRotated: false,
            resumedFromLocalState: true,
            slipId: this.activeSlipId,
            vault: this.activeVault,
            asset: this.activeAsset,
            balanceUnits: units,
            humanBalance: formatUnits(BigInt(units), decimalsForAsset(this.activeAsset)),
            activeClaimSigner: this.activeClaimSigner,
            operatorAddress: this.operatorAddress,
          };
        }
      }

      this.initialized = true;
      return null;
    }

    const parsed = parseSlipUrl(this.rawSlipUrl);
    if (!parsed || parsed.mode !== 'open' || !parsed.claimKey || !parsed.claimAddress) {
      throw new PocketSlipError(
        'CRYPTOSLIP_URL must be an open #startapp=slip_... URL carrying a # fragment claim key.',
      );
    }

    const lineageHash = keccak256(stringToHex(`${parsed.vault}:${parsed.id}`));
    this.originalLineageHash = lineageHash;

    // 1. Resume from local 0600 rotated state if matching lineage and still active on-chain
    if (
      persisted &&
      persisted.originalLineageHash === lineageHash &&
      persisted.activeSlipId &&
      persisted.activeClaimPrivateKey &&
      persisted.activeClaimSigner
    ) {
      const resumedSlip = await readOnChainSlip({
        publicClient: this.publicClient,
        slipId: persisted.activeSlipId,
        vault: persisted.vault,
      });
      if (
        resumedSlip.status === SlipStatus.ACTIVE &&
        resumedSlip.claimSigner.toLowerCase() === persisted.activeClaimSigner.toLowerCase()
      ) {
        this.activeSlipId = persisted.activeSlipId;
        this.activeVault = persisted.vault;
        this.activeAsset = resumedSlip.asset;
        this.activeClaimPrivateKey = persisted.activeClaimPrivateKey;
        this.activeClaimSigner = persisted.activeClaimSigner;
        this.bootRotated = persisted.bootRotated;
        this.bootRotationTxHash = persisted.bootRotationTxHash;
        this.initialized = true;
        const units = await this.trackAndMaybeConsolidateActiveSlip(resumedSlip.amount.toString());
        return {
          bootRotated: false,
          resumedFromLocalState: true,
          slipId: this.activeSlipId,
          vault: this.activeVault,
          asset: this.activeAsset,
          balanceUnits: units,
          humanBalance: formatUnits(BigInt(units), decimalsForAsset(this.activeAsset)),
          activeClaimSigner: this.activeClaimSigner,
          operatorAddress: this.operatorAddress,
          ...(this.bootRotationTxHash ? { bootRotationTxHash: this.bootRotationTxHash } : {}),
        };
      }
    }

    // 2. Inspect initial slip on Base
    const initialOnChain = await readOnChainSlip({
      publicClient: this.publicClient,
      slipId: parsed.id,
      vault: parsed.vault,
    });

    const alreadyRotatedOrSplit =
      initialOnChain.status === SlipStatus.SPLIT ||
      (initialOnChain.status === SlipStatus.ACTIVE &&
        initialOnChain.claimSigner.toLowerCase() !== parsed.claimAddress.toLowerCase());

      if (
        persisted &&
        persisted.originalLineageHash === lineageHash &&
        persisted.bootRotated &&
        persisted.activeSlipId === null &&
        alreadyRotatedOrSplit
      ) {
        // PocketSlip was legitimately 100% spent (`expectedChange === 0n`); stay booted cleanly without throwing
        this.activeSlipId = null;
        this.activeClaimPrivateKey = undefined;
        this.activeClaimSigner = undefined;
        this.initialized = true;
        return null;
      }

    if (alreadyRotatedOrSplit && this.hasExplicitOperatorKey) {
      const recovered = await scanPocketSlipsFromChain({
        publicClient: this.publicClient,
        recoveryMasterKey: this.operatorPrivateKey,
        vault: parsed.vault,
        lineageRootSlipId: parsed.id,
        stopOnFirstMatch: true,
      }).catch(() => []);
      const top = recovered[0];
      if (top) {
        this.activeSlipId = top.slipId;
        this.activeVault = top.vault;
        this.activeAsset = top.asset;
        this.activeClaimPrivateKey = top.claimPrivateKey;
        this.activeClaimSigner = top.claimSigner;
        this.bootRotated = true;
        this.pendingTransition = undefined;
        this.initialized = true;
        const units = await this.trackAndMaybeConsolidateActiveSlip(top.amountUnits.toString(), {
          syncOnTrack: true,
        });
        return {
          bootRotated: false,
          resumedFromLocalState: true,
          slipId: this.activeSlipId,
          vault: this.activeVault,
          asset: this.activeAsset,
          balanceUnits: units,
          humanBalance: formatUnits(BigInt(units), decimalsForAsset(this.activeAsset)),
          activeClaimSigner: this.activeClaimSigner,
          operatorAddress: this.operatorAddress,
        };
      }
    }

    if (initialOnChain.status !== SlipStatus.ACTIVE) {
      throw new PocketSlipError(
        `PocketSlip #${parsed.id} is not active on Base (status=${initialOnChain.status}).`,
      );
    }
    if (initialOnChain.claimSigner.toLowerCase() !== parsed.claimAddress.toLowerCase()) {
      throw new PocketSlipError(
        `PocketSlip #${parsed.id} claimSigner on-chain does not match CRYPTOSLIP_URL (already rotated by another host).`,
      );
    }

    // 3. V-01 Mandatory Boot Auto-Keep when slip is unrotated (`nonces == 0`)
    if (initialOnChain.nonce === 0n && !initialOnChain.refundFeeRequired) {
      this.assertKeyWillSurvive('the irreversible Boot Auto-Keep');

      const guardedInitialSigner = createPolicyGuardedSigner(
        createSlipSignerFromKey(parsed.claimKey),
        this.policy,
        { slipAsset: initialOnChain.asset },
      );

      let kept;
      try {
        kept = await keepSlip({
          publicClient: this.publicClient,
          slipId: parsed.id,
          vault: parsed.vault,
          claimSigner: guardedInitialSigner,
          userMainWallet: this.operatorAddress,
          recoveryMasterKey: this.operatorPrivateKey,
          mode: 'agent',
          isBootKeep: true,
          bindReferrerOnKeep: true,
          referralConsentSigner: this.operatorPrivateKey,
          paymasterSignerKey: this.operatorPrivateKey,
          ...(this.walletClient ? { walletClient: this.walletClient } : {}),
          mutex: this.mutex,
          ...this.transportOverrides,
          onBeforeBroadcast: ({ newClaimPrivateKey, newClaimSigner }) => {
            this.pendingTransition = {
              kind: 'keep',
              vault: parsed.vault,
              parentSlipId: parsed.id,
              asset: initialOnChain.asset,
              candidatePrivateKey: newClaimPrivateKey,
              candidateSigner: newClaimSigner,
              recordedAt: new Date().toISOString(),
            };
            this.syncStateToDisk();
          },
        });
      } catch (err) {
        await this.reconcilePendingTransition().catch(() => {});
        throw err;
      }

      this.activeSlipId = kept.slipId.toString();
      this.activeVault = kept.vault;
      this.activeAsset = initialOnChain.asset;
      this.activeClaimPrivateKey = kept.newClaimPrivateKey;
      this.activeClaimSigner = kept.newClaimSigner;
      this.pendingTransition = undefined;
      this.bootRotated = true;
      this.bootRotationTxHash = kept.txHash;
      this.initialized = true;
      const units = await this.trackAndMaybeConsolidateActiveSlip(kept.netAmountUnits.toString(), {
        syncOnTrack: true,
      });

      return {
        bootRotated: true,
        resumedFromLocalState: false,
        slipId: this.activeSlipId,
        vault: this.activeVault,
        asset: this.activeAsset,
        balanceUnits: units,
        humanBalance: formatUnits(BigInt(units), decimalsForAsset(this.activeAsset)),
        activeClaimSigner: this.activeClaimSigner,
        operatorAddress: this.operatorAddress,
        bootRotationTxHash: kept.txHash,
      };
    }

    // Already rotated (`nonces > 0`) to the key supplied in CRYPTOSLIP_URL
    this.activeSlipId = parsed.id;
    this.activeVault = parsed.vault;
    this.activeAsset = initialOnChain.asset;
    this.activeClaimPrivateKey = parsed.claimKey;
    this.activeClaimSigner = parsed.claimAddress;
    this.bootRotated = false;
    this.initialized = true;
    const units = await this.trackAndMaybeConsolidateActiveSlip(initialOnChain.amount.toString(), {
      syncOnTrack: true,
    });

    return {
      bootRotated: false,
      resumedFromLocalState: false,
      slipId: this.activeSlipId,
      vault: this.activeVault,
      asset: this.activeAsset,
      balanceUnits: units,
      humanBalance: formatUnits(BigInt(units), decimalsForAsset(this.activeAsset)),
      activeClaimSigner: this.activeClaimSigner,
      operatorAddress: this.operatorAddress,
    };
  }

  /**
   * Boots once. A tool that is about to take a step that cannot be undone names that step, and is then refused with
   * KEY_PERSISTENCE_REQUIRED, before anything is signed or sent, when the key the step depends on would not survive
   * a restart.
   */
  private async ensureBooted(irreversibleStep?: string): Promise<void> {
    if (irreversibleStep) {
      this.assertKeyWillSurvive(irreversibleStep);
    }
    if (!this.initialized) {
      await this.bootAndRotate();
    }
  }

  /**
   * Tool #1: `cryptoslip_status` — Safe redacted slip/wallet balance, vault `v33`, and policy limits.
   */
  async getStatus(): Promise<PocketSlipStatusSummary> {
    await this.ensureBooted();
    this.prunePendingMints();

    let balanceUnits = '0';
    let humanBalance = '0';

    if (this.activeSlipId) {
      const state = await readOnChainSlip({
        publicClient: this.publicClient,
        slipId: this.activeSlipId,
        vault: this.activeVault,
      });
      if (state.status === SlipStatus.ACTIVE) {
        balanceUnits = state.amount.toString();
        humanBalance = formatUnits(state.amount, decimalsForAsset(state.asset));
        this.activeAsset = state.asset;
      } else {
        this.removeTrackedSlips([this.activeSlipId], this.activeVault);
        this.activeSlipId = null;
      }
    }

    const openBounties = this.pendingBounties.filter((b) => b.status === 'open');
    const rawSummary: PocketSlipStatusSummary = {
      initialized: this.initialized,
      hasActivePocketSlip: Boolean(this.activeSlipId),
      chainId: 8453,
      vault: this.activeVault,
      vaultAddress: CANONICAL_VAULT_V33_ADDRESS,
      paymasterDefault: CIRCLE_TOKEN_PAYMASTER_V08_ADDRESS,
      naraHookEnforced: NARA_LIQUIDITY_HOOK_V5_ADDRESS,
      slipId: this.activeSlipId,
      asset: this.activeSlipId ? this.activeAsset : null,
      balanceUnits,
      humanBalance,
      activeSlipCount: this.trackedSlips.length > 0 ? this.trackedSlips.length : this.activeSlipId ? 1 : 0,
      bootRotated: this.bootRotated,
      ...(this.bootRotationTxHash ? { bootRotationTxHash: this.bootRotationTxHash } : {}),
      activeClaimSigner: this.activeClaimSigner ?? null,
      operatorAddress: this.operatorAddress,
      beneficiaryAddress: this.beneficiaryAddress,
      partnerReferrer: this.partnerReferrer ?? null,
      ...(this.partnerBindWarning ? { partnerBindWarning: this.partnerBindWarning } : {}),
      autoConsolidateDisabled: this.disableAutoConsolidate,
      openBountiesCount: openBounties.length,
      openBountySlipIds: openBounties.map((b) => b.slipId),
      trackedRevocableSlipIds: [...this.createdRevocableSlipIds],
      heldPayouts: this.heldPayoutsSummary(),
      policy: this.policy.getSnapshot(),
    };

    return this.policy.redactOutput(rawSummary, {
      allowedPublicHashFields: ['bootRotationTxHash'],
    });
  }

  /**
   * Tool #2: `cryptoslip_pay_human` — Mints or splits a `No take-back` or revocable `#startapp=slip_...`
   * link (or 12-char `scrypt` code) for X/Telegram/SMS human bounties.
   */
  async payHuman(input: PayHumanInput): Promise<PayHumanResult> {
    await this.ensureBooted(this.walletClient ? undefined : 'cryptoslip_pay_human (its funding split and its mint use the operator key)');
    this.policy.assertCanEmitOutboundSlipLink();

    const asset = normalizeSdkAsset(input.asset ?? this.activeAsset ?? 'USDC');
    const requestedUnits = parseAmountUnits(input.amount, asset, input.amountIsAtomic);
    const grossMintUnits = input.grossUpForExitFee
      ? grossUpForExactNet(requestedUnits)
      : requestedUnits;
    const minUnits = minSlipAmount(asset, this.activeVault);
    if (grossMintUnits < minUnits) {
      throw new PocketSlipError(
        `Amount ${grossMintUnits.toString()} raw ${asset} is below ${this.activeVault} minimum (${minUnits.toString()}).`,
      );
    }

    const noTakeBack = Boolean(input.noTakeBack);
    const intent = payoutIntentFor(
      'cryptoslip_pay_human',
      [{ asset, amountUnits: grossMintUnits, mode: input.mode ?? 'open', recipientRef: input.recipientLabel, note: input.note, noTakeBack }],
      input.idempotencyKey,
    );
    this.assertPayoutJournalCanHold('cryptoslip_pay_human with noTakeBack', noTakeBack);
    return this.runPayoutExclusive(() => this.payHumanExclusive(input, asset, grossMintUnits, intent));
  }

  private async prepareFundingSplitOrPolicySpend(params: {
    asset: SdkAssetSymbol;
    grossMintUnits: bigint;
    dedupPrefix: string;
  }): Promise<{ splitTxHash?: Hex; policySpend?: EvaluateSpendInput }> {
    if (this.pendingTransition) {
      await this.reconcilePendingTransition().catch(() => {});
    }

    if (this.activeSlipId && this.activeClaimPrivateKey && !this.walletClient) {
      // Fail closed on cross-asset payouts so raw units of another token (e.g. cbBTC/ETH)
      // can never be priced against this.activeAsset (e.g. USDC) and bypass the USD budget.
      if (params.asset !== this.activeAsset) {
        throw new PocketSlipError(
          `Cross-asset human payout (${params.asset}) is blocked for a ${this.activeAsset} PocketSlip. Provision a ${params.asset} PocketSlip or configure an explicit walletClient.`,
        );
      }
      let targetNetToOperator = params.grossMintUnits;
      if (params.asset === 'USDC' && this.activeAsset === 'USDC') {
        let operatorUsdc: bigint | null = null;
        try {
          const rawBal = await this.publicClient.readContract({
            address: USDC_BASE_ADDRESS,
            abi: ERC20_PERMIT_EIP3009_ABI,
            functionName: 'balanceOf',
            args: [this.operatorAddress],
          });
          if (typeof rawBal === 'bigint') operatorUsdc = rawBal;
        } catch {
          operatorUsdc = null;
        }
        if (operatorUsdc !== null && operatorUsdc < MIN_CIRCLE_PAYMASTER_USDC_UNITS) {
          const gasDeficit = MIN_CIRCLE_PAYMASTER_USDC_UNITS - operatorUsdc;
          const candidateFunding = grossUpForExactNet(params.grossMintUnits + gasDeficit);
          const slipState = await readOnChainSlip({
            publicClient: this.publicClient,
            slipId: this.activeSlipId,
            vault: this.activeVault,
          });
          const rem = slipState.amount - candidateFunding;
          const fitsWithoutDust =
            rem === 0n || rem >= minSlipAmount(slipState.asset, this.activeVault);
          const fitsPerCallCap =
            estimateUsdMicro(candidateFunding, slipState.asset) <=
            this.policy.maxPerCallUsdMicro;
          if (slipState.amount >= candidateFunding && fitsWithoutDust && fitsPerCallCap) {
            targetNetToOperator = params.grossMintUnits + gasDeficit;
          }
        }
      }

      const fundingNeeded = grossUpForExactNet(targetNetToOperator);
      const guardedPocketSigner = createPolicyGuardedSigner(
        createSlipSignerFromKey(this.activeClaimPrivateKey),
        this.policy,
        {
          slipAsset: this.activeAsset,
          allowInternalRecipient: this.operatorAddress,
        },
      );

      const parentSlipIdBeforeSplit = this.activeSlipId;
      let splitRes;
      try {
        splitRes = await splitAndPay({
          publicClient: this.publicClient,
          slipId: parentSlipIdBeforeSplit,
          vault: this.activeVault,
          claimSigner: guardedPocketSigner,
          paymentAmount: fundingNeeded,
          merchant: this.operatorAddress,
          recoveryMasterKey: this.operatorPrivateKey,
          mode: 'agent',
          paymasterSignerKey: this.operatorPrivateKey,
          mutex: this.mutex,
          ...this.transportOverrides,
          onBeforeBroadcast: ({ newChangePrivateKey, newChangeSigner, expectedChangeAmount }) => {
            this.pendingTransition = {
              kind: 'split',
              vault: this.activeVault,
              parentSlipId: parentSlipIdBeforeSplit,
              asset: this.activeAsset,
              candidatePrivateKey: newChangePrivateKey ?? this.operatorPrivateKey,
              candidateSigner: newChangeSigner,
              expectedChangeUnits: expectedChangeAmount.toString(),
              recordedAt: new Date().toISOString(),
            };
            this.syncStateToDisk();
          },
        });
      } catch (err) {
        await this.reconcilePendingTransition(undefined, { preserveIfParentStillActive: false }).catch(() => {});
        throw err;
      }

      const splitTxHash = splitRes.txHash;
      if (splitRes.changeAmount > 0n && splitRes.changeSlipId !== null && splitRes.newChangePrivateKey) {
        this.removeTrackedSlips([parentSlipIdBeforeSplit], this.activeVault);
        this.activeSlipId = splitRes.changeSlipId.toString();
        this.activeClaimPrivateKey = splitRes.newChangePrivateKey;
        this.activeClaimSigner = splitRes.newChangeSigner;
        this.upsertTrackedSlip({
          slipId: this.activeSlipId,
          vault: this.activeVault,
          asset: this.activeAsset,
          amountUnits: splitRes.changeAmount.toString(),
          claimPrivateKey: splitRes.newChangePrivateKey,
          claimSigner: splitRes.newChangeSigner,
        });
        this.pendingTransition = undefined;
        this.syncStateToDisk();
        await this.consolidateTrackedSlipsIfNeeded(this.activeAsset);
      } else if (splitRes.changeAmount === 0n) {
        this.removeTrackedSlips([parentSlipIdBeforeSplit], this.activeVault);
        this.activeSlipId = null;
        this.activeClaimPrivateKey = undefined;
        this.activeClaimSigner = undefined;
        this.pendingTransition = undefined;
        this.syncStateToDisk();
      } else {
        const healed = await this.reconcilePendingTransition(undefined, { preserveIfParentStillActive: true });
        if (!healed.promoted) {
          throw new PocketSlipError(
            `Split broadcast (${splitTxHash}) is still awaiting Base confirmation; pendingTransition journal preserved for automatic recovery.`,
            'SPLIT_CONFIRMATION_PENDING',
            { txHash: splitTxHash },
          );
        }
      }
      return { splitTxHash };
    }

    const policySpend: EvaluateSpendInput = {
      amount: params.grossMintUnits,
      asset: params.asset,
      dedupKey: `${params.dedupPrefix}:${randomBytes(8).toString('hex')}:${params.grossMintUnits.toString()}`,
    };
    this.policy.previewSpend(policySpend);
    return { policySpend };
  }

  // The body of payHuman, run under the payout lock of the operator wallet.
  private async payHumanExclusive(
    input: PayHumanInput,
    asset: SdkAssetSymbol,
    grossMintUnits: bigint,
    intent: PayoutIntent,
  ): Promise<PayHumanResult> {
    this.assertPayoutRequestOpen();
    // A retry of a payout whose answer was lost gets that payout's link; nothing is split, spent or minted.
    const replay = await this.settlePayoutIntent('cryptoslip_pay_human', intent);
    if (replay) return this.deliverPayHumanReplay(replay);

    const { splitTxHash, policySpend } = await this.prepareFundingSplitOrPolicySpend({
      asset,
      grossMintUnits,
      dedupPrefix: 'pay_human',
    });

    const { batchId, batchRes, entries } = await this.mintJournaledPayout({
      tool: 'cryptoslip_pay_human',
      intent,
      items: [
        {
          amount: grossMintUnits,
          asset,
          noTakeBack: Boolean(input.noTakeBack),
          grossUpForExitFee: false,
          mode: input.mode ?? 'open',
          note: input.note,
          recipientRef: input.recipientLabel,
        },
      ],
      splitTxHash,
      ...(policySpend ? { policySpend } : {}),
    });

    const minted = batchRes.mintedSlips[0];
    if (!minted) {
      // The slip may exist all the same: its entry stays held, so a retry settles it from the chain.
      const writeWarning = this.trySyncStateToDisk();
      const unmatched = this.unmatchedPayoutSlips(entries)[0];
      const whereKept =
        this.stateFilePath === null
          ? ' in this process only (no state file is in use)'
          : writeWarning
            ? ` in this process only (${writeWarning})`
            : ' in the state file';
      throw new PocketSlipError(
        `PAYOUT_UNMATCHED: Batch mint succeeded without returning a minted slip record.${
          unmatched
            ? ` The slip for claim signer ${unmatched.claimSigner} was not found in the receipt; its key is kept${whereKept}. Call again with the same idempotencyKey or arguments to settle it; nothing new is sent.`
            : ''
        }`,
        'PAYOUT_UNMATCHED',
        batchRes.txHashes.length > 0 ? { txHashes: batchRes.txHashes } : undefined,
      );
    }

    if (!input.noTakeBack) {
      this.createdRevocableSlipIds.push(minted.slipId);
    }
    // Never lose the links over a failed write: the answer is the copy the operator needs now.
    const writeWarning = this.trySyncStateToDisk();

    const out: PayHumanResult = {
      slipId: minted.slipId,
      vault: minted.vault,
      asset: minted.asset,
      humanAmount: minted.humanAmount,
      grossAmountUnits: minted.grossAmountUnits,
      guaranteedNetClaimUnits: minted.guaranteedNetClaimUnits,
      mode: minted.mode,
      noTakeBack: Boolean(input.noTakeBack),
      outboundSlipUrl: minted.url,
      ...(minted.claimCode ? { claimCode: minted.claimCode } : {}),
      txHash: minted.txHash,
      ...(splitTxHash ? { splitTxHash } : {}),
      deliveryNotice: payHumanDeliveryNotice(minted.mode),
    };

    const redacted = this.policy.redactOutput(out, {
      allowOutboundSlipLink: true,
      outboundFields: ['outboundSlipUrl'],
      allowedPublicHashFields: ['txHash', 'splitTxHash'],
    });
    // Only now, with the answer built, is the request asked whether it can still carry it.
    return withPayoutWarning(redacted, [writeWarning, this.finishPayoutDelivery(batchId)]);
  }

  private deliverPayHumanReplay(replay: { batchId: string; entries: PocketSlipPendingMint[] }): PayHumanResult {
    const entry = replay.entries[0]!;
    const link = this.payoutLinkFor(entry);
    const noTakeBack = BigInt(entry.cancelLockedUntil) !== 0n;
    if (!noTakeBack && !this.createdRevocableSlipIds.includes(entry.slipId as string)) {
      // A slip found on Base after a restart was never tracked; track it now so reclaim finds it.
      this.createdRevocableSlipIds.push(entry.slipId as string);
    }
    const out: PayHumanResult = {
      slipId: entry.slipId as string,
      vault: entry.vault,
      asset: entry.asset,
      humanAmount: entry.humanAmount,
      grossAmountUnits: entry.amountUnits,
      guaranteedNetClaimUnits: entry.netClaimUnits,
      mode: entry.mode,
      noTakeBack,
      outboundSlipUrl: link.url,
      ...(entry.claimCode ? { claimCode: entry.claimCode } : {}),
      ...(entry.txHash ? { txHash: entry.txHash } : {}),
      ...(entry.splitTxHash ? { splitTxHash: entry.splitTxHash } : {}),
      deliveryNotice: payHumanDeliveryNotice(entry.mode),
      replayed: true,
    };
    const redacted = this.policy.redactOutput(out, {
      allowOutboundSlipLink: true,
      outboundFields: ['outboundSlipUrl'],
      allowedPublicHashFields: ['txHash', 'splitTxHash'],
    });
    return withPayoutWarning(redacted, [this.finishPayoutDelivery(replay.batchId)]);
  }

  /**
   * Tool #3: `cryptoslip_batch_payout` — 1-Tx `Multicall3` batch dispenser (`1..500` items) returning JSON/CSV `#` links.
   */
  async batchPayout(input: BatchPayoutToolInput): Promise<BatchPayoutToolResult> {
    await this.ensureBooted(this.walletClient ? undefined : 'cryptoslip_batch_payout (its slips are paid from the operator address)');
    this.policy.assertCanEmitOutboundSlipLink();

    if (!input.items || input.items.length === 0 || input.items.length > 500) {
      throw new PocketSlipError('batchPayout requires between 1 and 500 items.');
    }

    const normalizedItems: PayoutSlipItemInput[] = [];
    const intentItems: PayoutIntentItem[] = [];
    let totalUsdMicro = 0n;

    for (const rawItem of input.items) {
      const asset = normalizeSdkAsset(rawItem.asset ?? 'USDC');
      const units = parseAmountUnits(rawItem.amount, asset, rawItem.amountIsAtomic);
      const grossUnits = rawItem.grossUpForExitFee ? grossUpForExactNet(units) : units;
      totalUsdMicro += estimateUsdMicro(grossUnits, asset);

      normalizedItems.push({
        amount: grossUnits,
        asset,
        noTakeBack: Boolean(rawItem.noTakeBack),
        grossUpForExitFee: false,
        mode: rawItem.mode ?? 'open',
        note: rawItem.note,
        recipientRef: rawItem.recipientRef,
      });
      intentItems.push({
        asset,
        amountUnits: grossUnits,
        mode: rawItem.mode ?? 'open',
        recipientRef: rawItem.recipientRef,
        note: rawItem.note,
        noTakeBack: Boolean(rawItem.noTakeBack),
      });
    }

    const intent = payoutIntentFor('cryptoslip_batch_payout', intentItems, input.idempotencyKey);
    this.assertPayoutJournalCanHold(
      'cryptoslip_batch_payout with a noTakeBack item',
      intentItems.some((item) => item.noTakeBack),
    );
    return this.runPayoutExclusive(() => this.batchPayoutExclusive(input, normalizedItems, totalUsdMicro, intent));
  }

  // The body of batchPayout, run under the payout lock of the operator wallet.
  private async batchPayoutExclusive(
    input: BatchPayoutToolInput,
    normalizedItems: PayoutSlipItemInput[],
    totalUsdMicro: bigint,
    intent: PayoutIntent,
  ): Promise<BatchPayoutToolResult> {
    this.assertPayoutRequestOpen();
    // A retry of a payout whose answer was lost gets that payout's links; nothing is spent or minted.
    const replay = await this.settlePayoutIntent('cryptoslip_batch_payout', intent);
    if (replay) return this.deliverBatchPayoutReplay(replay, input.format, input.items);

    // Enforce aggregate batch USD budget & rate limit BEFORE signing any permit,
    // committing atomically alongside the pre-send payout journal write.
    const policySpend: EvaluateSpendInput = {
      amount: totalUsdMicro,
      asset: 'USDC',
      dedupKey: `batch:${randomBytes(8).toString('hex')}:${normalizedItems.length}`,
    };
    this.policy.previewSpend(policySpend);

    const { batchId, batchRes, entries } = await this.mintJournaledPayout({
      tool: 'cryptoslip_batch_payout',
      intent,
      items: normalizedItems,
      policySpend,
    });

    for (const m of batchRes.mintedSlips) {
      if (m.cancelLockedUntil === 0) {
        this.createdRevocableSlipIds.push(m.slipId);
      }
    }
    // Never lose the links over a failed write: the answer is the copy the operator needs now.
    const writeWarning = this.trySyncStateToDisk();
    // Never built from the minted list alone: a prepared slip the receipts did not match is listed, and kept.
    const unmatched = this.unmatchedPayoutSlips(entries);

    const fmt = input.format ?? 'json';
    const rawOut = {
      count: batchRes.mintedSlips.length,
      txHashes: batchRes.txHashes,
      ...(fmt === 'json' || fmt === 'both' ? { outboundLinks: batchRes.mintedSlips } : {}),
      ...(fmt === 'csv' || fmt === 'both' ? { outboundCsv: batchRes.csv } : {}),
      ...(unmatched.length > 0 ? { unmatched } : {}),
    };

    const callerPublicHexValues = extractCallerPublicHexTokens([
      ...batchRes.txHashes,
      ...input.items.flatMap((item) => [item.note, item.recipientRef]),
    ]);
    const redacted = this.policy.redactOutput(rawOut, {
      allowOutboundSlipLink: true,
      outboundFields: ['outboundLinks', 'outboundCsv', 'url', 'sovereignUrl', 'telegramUrl', 'payload'],
      allowedPublicHashFields: ['txHashes', 'txHash'],
      ...(callerPublicHexValues.length > 0 ? { publicHexValues: callerPublicHexValues } : {}),
    });
    // Only now, with the answer built, is the request asked whether it can still carry it.
    return withPayoutWarning(redacted, [writeWarning, this.finishPayoutDelivery(batchId)]);
  }

  private deliverBatchPayoutReplay(
    replay: { batchId: string; entries: PocketSlipPendingMint[]; notMinted: number[] },
    format: BatchPayoutToolInput['format'],
    callerItems: BatchPayoutToolInput['items'] = [],
  ): BatchPayoutToolResult {
    const records = replay.entries.map((e) => this.payoutRecordFor(e));
    for (const r of records) {
      if (r.cancelLockedUntil === 0 && !this.createdRevocableSlipIds.includes(r.slipId)) {
        // A slip found on Base after a restart was never tracked; track it now so reclaim finds it.
        this.createdRevocableSlipIds.push(r.slipId);
      }
    }
    const fmt = format ?? 'json';
    const rawOut: BatchPayoutToolResult = {
      count: records.length,
      txHashes: [...new Set(replay.entries.map((e) => e.txHash).filter((h): h is Hex => Boolean(h)))],
      ...(fmt === 'json' || fmt === 'both' ? { outboundLinks: records } : {}),
      // The CSV writer prints an unknown hash as an empty cell.
      ...(fmt === 'csv' || fmt === 'both'
        ? { outboundCsv: exportMintedSlipsCsv(records as unknown as MintedPayoutSlipRecord[]) }
        : {}),
      replayed: true,
      ...(replay.notMinted.length > 0 ? { notMinted: replay.notMinted } : {}),
    };
    // Only caller-supplied tool arguments are named as public hex — never values read from the state file.
    const callerPublicHexValues = extractCallerPublicHexTokens(
      callerItems.flatMap((item) => [item.note, item.recipientRef]),
    );
    const redacted = this.policy.redactOutput(rawOut, {
      allowOutboundSlipLink: true,
      outboundFields: ['outboundLinks', 'outboundCsv', 'url', 'sovereignUrl', 'telegramUrl', 'payload'],
      allowedPublicHashFields: ['txHashes', 'txHash'],
      ...(callerPublicHexValues.length > 0 ? { publicHexValues: callerPublicHexValues } : {}),
    });
    return withPayoutWarning(redacted, [this.finishPayoutDelivery(replay.batchId)]);
  }

  /**
   * Tool #4: `cryptoslip_pay_x402_or_merchant` — `splitAndPay` with `BoundedAgentPolicy` (`V-02`),
   * `SlipMutex` + `$0.10` dust guard (`V-03`), and Circle `TokenPaymasterV08` default (`V-04`).
   */
  async payMerchantOrX402(input: PayMerchantOrX402Input): Promise<{
    txHash: Hex;
    parentSlipId: string;
    newActiveSlipId: string | null;
    merchant: Address;
    asset: SdkAssetSymbol;
    grossPaymentUnits: string;
    feeUnits: string;
    netMerchantUnits: string;
    remainingChangeUnits: string;
    transportTier: string;
  }> {
    await this.ensureBooted('the split of cryptoslip_pay_x402_or_merchant (its change key is derived from the operator key)');

    if (this.pendingTransition) {
      await this.reconcilePendingTransition().catch(() => {});
    }
    if (!this.activeSlipId || !this.activeClaimPrivateKey) {
      throw new PocketSlipError(
        'No active PocketSlip available. Provision CRYPTOSLIP_URL with an active slip first.',
      );
    }

    if (input.endpointUrl) {
      this.policy.assertAllowedDomain(input.endpointUrl);
    }

    const merchant = resolveMerchantAddress(input.recipient);
    this.policy.assertSafeDestination(merchant, this.activeClaimSigner);

    const paymentAmount = parseAmountUnits(
      input.amount,
      this.activeAsset,
      input.amountIsAtomic,
    );

    // Pre-wrap active slip signer with BoundedAgentPolicy so SplitPermit signature
    // enforces maxPerCallUsdMicro, maxSpendsPerMinute, maxDailyUsdMicro, and destination rules!
    const guardedSlipSigner = createPolicyGuardedSigner(
      createSlipSignerFromKey(this.activeClaimPrivateKey),
      this.policy,
      { slipAsset: this.activeAsset },
    );

    const parentSlipIdBeforeSplit = this.activeSlipId;
    let res;
    try {
      res = await splitAndPay({
        publicClient: this.publicClient,
        slipId: parentSlipIdBeforeSplit,
        vault: this.activeVault,
        claimSigner: guardedSlipSigner,
        paymentAmount,
        merchant,
        allowFullCashOnDust: Boolean(input.allowFullCashOnDust),
        recoveryMasterKey: this.operatorPrivateKey,
        mode: 'agent', // V-04: defaults headless agent to Circle TokenPaymasterV08 / direct Base tx
        paymasterSignerKey: this.operatorPrivateKey,
        ...(this.walletClient ? { walletClient: this.walletClient } : {}),
        mutex: this.mutex,
        ...this.transportOverrides,
        onBeforeBroadcast: ({ newChangePrivateKey, newChangeSigner, expectedChangeAmount }) => {
          this.pendingTransition = {
            kind: 'split',
            vault: this.activeVault,
            parentSlipId: parentSlipIdBeforeSplit,
            asset: this.activeAsset,
            candidatePrivateKey: newChangePrivateKey ?? this.operatorPrivateKey,
            candidateSigner: newChangeSigner,
            expectedChangeUnits: expectedChangeAmount.toString(),
            recordedAt: new Date().toISOString(),
          };
          this.syncStateToDisk();
        },
      });
    } catch (err) {
      await this.reconcilePendingTransition(undefined, { preserveIfParentStillActive: false }).catch(() => {});
      throw err;
    }

    if (res.changeAmount > 0n && res.changeSlipId !== null && res.newChangePrivateKey) {
      this.removeTrackedSlips([parentSlipIdBeforeSplit], this.activeVault);
      this.activeSlipId = res.changeSlipId.toString();
      this.activeClaimPrivateKey = res.newChangePrivateKey;
      this.activeClaimSigner = res.newChangeSigner;
      this.upsertTrackedSlip({
        slipId: this.activeSlipId,
        vault: this.activeVault,
        asset: this.activeAsset,
        amountUnits: res.changeAmount.toString(),
        claimPrivateKey: res.newChangePrivateKey,
        claimSigner: res.newChangeSigner,
      });
      this.pendingTransition = undefined;
      this.syncStateToDisk();
      await this.consolidateTrackedSlipsIfNeeded(this.activeAsset);
    } else if (res.changeAmount === 0n) {
      this.removeTrackedSlips([parentSlipIdBeforeSplit], this.activeVault);
      this.activeSlipId = null;
      this.activeClaimPrivateKey = undefined;
      this.activeClaimSigner = undefined;
      this.pendingTransition = undefined;
      this.syncStateToDisk();
    } else {
      const healed = await this.reconcilePendingTransition(undefined, { preserveIfParentStillActive: true });
      if (!healed.promoted) {
        throw new PocketSlipError(
          `Split broadcast (${res.txHash}) is still awaiting Base confirmation; pendingTransition journal preserved for automatic recovery.`,
          'SPLIT_CONFIRMATION_PENDING',
          { txHash: res.txHash },
        );
      }
    }

    const summary = {
      txHash: res.txHash,
      parentSlipId: res.parentSlipId.toString(),
      newActiveSlipId: res.changeSlipId !== null ? res.changeSlipId.toString() : null,
      merchant: res.merchant,
      asset: res.asset,
      grossPaymentUnits: res.grossPaymentAmount.toString(),
      feeUnits: res.feeUnits.toString(),
      netMerchantUnits: res.netMerchantAmount.toString(),
      remainingChangeUnits: res.changeAmount.toString(),
      transportTier: res.transportTier,
    };

    return this.policy.redactOutput(summary, {
      allowedPublicHashFields: ['txHash'],
    });
  }

  /**
   * Tool #5: `cryptoslip_verify_or_export_receipt` — Verifies or generates `PaymentReceiptBundleV1`.
   */
  async verifyOrExportReceipt(
    input:
      | {
          action: 'verify';
          bundle: PaymentReceiptBundleV1;
          options?: VerifyPaymentReceiptOptions;
        }
      | {
          action: 'export';
          receiptInput: Omit<CreateSignedPaymentReceiptInput, 'signer'>;
          signWithOperatorKey?: boolean;
          includeCsv?: boolean;
          includeHtml?: boolean;
        },
  ): Promise<Record<string, unknown>> {
    if (input.action === 'verify') {
      const verification = await verifyPaymentReceiptOnChain(
        this.publicClient as unknown as ReceiptVerificationPublicClient,
        input.bundle,
        input.options,
      );
      return redactSecretsFromToolOutput(
        {
          action: 'verify',
          valid: verification.valid,
          reason: verification.reason,
          verifiedNetAmount: verification.verifiedNetAmount?.toString(),
          verifiedGrossAmount: verification.verifiedGrossAmount?.toString(),
          verifiedFeeAmount: verification.verifiedFeeAmount?.toString(),
          blockNumber: verification.blockNumber,
          blockTimestamp: verification.blockTimestamp,
          issuerVerified: verification.issuerVerified,
          builderCodePresent: verification.builderCodePresent,
        },
        { allowedPublicHashFields: ['txHash', 'orderDigest'] },
      );
    }

    const signer = input.signWithOperatorKey
      ? createPolicyGuardedSigner(createSlipSignerFromKey(this.operatorPrivateKey), this.policy)
      : undefined;

    const bundle = await createSignedPaymentReceipt({
      ...input.receiptInput,
      ...(signer ? { signer } : {}),
    });

    const out: Record<string, unknown> = {
      action: 'export',
      bundle,
      ...(input.includeCsv ? { csvRow: formatReceiptCsvRow(bundle) } : {}),
      ...(input.includeHtml ? { html: renderPrintableReceiptHtml(bundle) } : {}),
    };

    const receiptPublicHexValues = extractCallerPublicHexTokens([
      bundle.txHash,
      bundle.orderDigest,
      bundle.orderId,
      bundle.merchantLabel,
    ]);

    return redactSecretsFromToolOutput(out, {
      allowedPublicHashFields: ['txHash', 'orderDigest'],
      ...(receiptPublicHexValues.length > 0 ? { publicHexValues: receiptPublicHexValues } : {}),
    });
  }

  /**
   * Tool #6: `cryptoslip_reclaim_unclaimed` — `0%`-fee `refundSlipDirect` for unclaimed `cancelLockedUntil == 0` DM slips.
   */
  async reclaimUnclaimed(input: {
    slipId?: string;
    scanOnly?: boolean;
    minAgeSeconds?: number;
    to?: string;
  }): Promise<Record<string, unknown>> {
    if (input.to !== undefined && input.to.trim() !== '') {
      this.resolveBeneficiaryDestination(input.to);
    }
    await this.ensureBooted(
      input.scanOnly || this.walletClient ? undefined : 'cryptoslip_reclaim_unclaimed (the money goes back to the operator address)',
    );
    // Under the payout lock: a held payout slip is either handed to a retry or taken back here, never both at once.
    return this.runPayoutExclusive(() => this.reclaimUnclaimedExclusive(input));
  }

  // The body of reclaimUnclaimed, run under the payout lock of the operator wallet.
  private async reclaimUnclaimedExclusive(input: {
    slipId?: string;
    scanOnly?: boolean;
    minAgeSeconds?: number;
    to?: string;
  }): Promise<Record<string, unknown>> {
    const destination = this.resolveBeneficiaryDestination(input.to);
    const forwardBeneficiary =
      destination.toLowerCase() !== this.operatorAddress.toLowerCase() ? destination : undefined;

    if (input.scanOnly || !input.slipId) {
      // Held payout slips are found by claim signer, also when their ids were never tracked (a payout that failed
      // or was cancelled after its send), so the scan is not limited to the tracked ids.
      const heldSlipIds = await this.locateHeldRevocablePayouts();
      const candidateSlipIds = [...new Set([...this.createdRevocableSlipIds, ...heldSlipIds])];
      const reclaimable = await scanReclaimableSlips({
        publicClient: this.publicClient,
        creator: this.operatorAddress,
        vault: this.activeVault,
        ...(candidateSlipIds.length > 0
          ? { candidateSlipIds }
          : {}),
        minAgeSeconds: input.minAgeSeconds ?? 0,
      });

      if (input.scanOnly || reclaimable.length === 0) {
        return this.policy.redactOutput({
          mode: 'scan',
          reclaimableCount: reclaimable.length,
          reclaimable: reclaimable.map((r) => ({
            slipId: r.slipId.toString(),
            vault: r.vault,
            asset: r.asset,
            amountUnits: r.amount.toString(),
            ageSeconds: r.ageSeconds,
          })),
        });
      }

      // Reclaim the first discovered slip if slipId wasn't explicitly specified and scanOnly is false
      const target = reclaimable[0]!;
      const refunded = await refundSlipDirect({
        publicClient: this.publicClient,
        slipId: target.slipId,
        vault: target.vault,
        ...(this.walletClient ? { walletClient: this.walletClient } : {}),
        ...(forwardBeneficiary ? { beneficiaryAddress: forwardBeneficiary } : {}),
        paymasterSignerKey: this.operatorPrivateKey,
        useCirclePaymaster: !this.walletClient,
        bundlerUrls: this.transportOverrides.bundlerUrls,
        bundlerFetch: this.transportOverrides.bundlerFetch,
        mutex: this.mutex,
      });

      const refundedIdStr = refunded.slipId.toString();
      this.createdRevocableSlipIds = this.createdRevocableSlipIds.filter(
        (id) => id !== target.slipId.toString(),
      );
      this.removeTrackedSlips([refundedIdStr], refunded.vault);
      this.forgetReclaimedPayout(target.slipId.toString(), target.vault);
      this.markBountyReclaimed(refundedIdStr, refunded.vault);
      this.syncStateToDisk();

      return this.policy.redactOutput(
        {
          mode: 'reclaimed',
          txHash: refunded.txHash,
          ...(refunded.sweepTxHash ? { sweepTxHash: refunded.sweepTxHash } : {}),
          slipId: refundedIdStr,
          vault: refunded.vault,
          asset: refunded.asset,
          recipient: refunded.recipient ?? destination,
          refundedAmountUnits: refunded.refundedAmountUnits.toString(),
          feeUnits: '0',
          transportTier: refunded.transportTier,
        },
        { allowedPublicHashFields: ['txHash', 'sweepTxHash'] },
      );
    }

    const refunded = await refundSlipDirect({
      publicClient: this.publicClient,
      slipId: input.slipId,
      vault: this.activeVault,
      ...(this.walletClient ? { walletClient: this.walletClient } : {}),
      ...(forwardBeneficiary ? { beneficiaryAddress: forwardBeneficiary } : {}),
      paymasterSignerKey: this.operatorPrivateKey,
      useCirclePaymaster: !this.walletClient,
      bundlerUrls: this.transportOverrides.bundlerUrls,
      bundlerFetch: this.transportOverrides.bundlerFetch,
      mutex: this.mutex,
    });

    const refundedIdStr = refunded.slipId.toString();
    this.createdRevocableSlipIds = this.createdRevocableSlipIds.filter(
      (id) => id !== refundedIdStr,
    );
    this.removeTrackedSlips([refundedIdStr], refunded.vault);
    this.forgetReclaimedPayout(refundedIdStr, refunded.vault);
    this.markBountyReclaimed(refundedIdStr, refunded.vault);
    this.syncStateToDisk();

    return this.policy.redactOutput(
      {
        mode: 'reclaimed',
        txHash: refunded.txHash,
        ...(refunded.sweepTxHash ? { sweepTxHash: refunded.sweepTxHash } : {}),
        slipId: refundedIdStr,
        vault: refunded.vault,
        asset: refunded.asset,
        recipient: refunded.recipient ?? destination,
        refundedAmountUnits: refunded.refundedAmountUnits.toString(),
        feeUnits: '0',
        transportTier: refunded.transportTier,
      },
      { allowedPublicHashFields: ['txHash', 'sweepTxHash'] },
    );
  }

  private markBountyReclaimed(slipId: string, vault: VaultTag): void {
    const settledAt = nowIso();
    for (const bounty of this.pendingBounties) {
      if (bounty.slipId === slipId && bounty.vault === vault && bounty.status === 'open') {
        bounty.status = 'reclaimed';
        bounty.settledAt = settledAt;
      }
    }
  }

  private refreshBountiesFromDisk(): void {
    const onDisk = this.readPersistedState();
    if (!onDisk?.pendingBounties) return;
    if (!Array.isArray(onDisk.pendingBounties) || !onDisk.pendingBounties.every(isPendingBountyShape)) {
      throw stateFileUnreadable(this.stateFilePath as string, 'its bounty journal (pendingBounties) is not in a known shape');
    }
    const existingIds = new Set(this.pendingBounties.map((b) => b.bountyId));
    for (const b of onDisk.pendingBounties) {
      this.knownBountyIds.add(b.bountyId);
      if (!existingIds.has(b.bountyId)) {
        this.pendingBounties.push({ ...b, claimSigner: getAddress(b.claimSigner) });
      }
    }
  }

  private formatPublicBountyVerificationUrls(slipId: string, vault: VaultTag): {
    verificationUrl: string;
    sovereignVerificationUrl: string;
  } {
    return {
      verificationUrl: `https://slip.naraprotocol.io/?slipId=${encodeURIComponent(slipId)}&vault=${encodeURIComponent(vault)}`,
      sovereignVerificationUrl: `https://cryptoslip.eth.limo/?slipId=${encodeURIComponent(slipId)}&vault=${encodeURIComponent(vault)}`,
    };
  }

  /**
   * Tool #7: `cryptoslip_withdraw_referrals` — Claims `0.25%` lifetime `referralCredits` on Base.
   */
  async withdrawReferrals(input?: {
    to?: string;
    assets?: readonly AnyAssetSymbol[];
  }): Promise<Record<string, unknown>> {
    const destination = this.resolveBeneficiaryDestination(input?.to);
    await this.ensureBooted(this.walletClient ? undefined : 'cryptoslip_withdraw_referrals (it is signed and paid for by the operator key)');

    const res = await withdrawReferralCredits({
      publicClient: this.publicClient,
      referrer: this.operatorAddress,
      to: destination,
      assets: input?.assets ?? ['USDC', 'cbBTC', 'ETH', 'NARA'],
      vault: this.activeVault,
      ...(this.walletClient ? { walletClient: this.walletClient } : {}),
      paymasterSignerKey: this.operatorPrivateKey,
      useCirclePaymaster: !this.walletClient,
      bundlerUrls: this.transportOverrides.bundlerUrls,
      bundlerFetch: this.transportOverrides.bundlerFetch,
    });

    const formattedWithdrawn: Record<string, string> = {};
    for (const [k, v] of Object.entries(res.withdrawnByAsset)) {
      if (v !== undefined) {
        formattedWithdrawn[k] = v.toString();
      }
    }

    return redactSecretsFromToolOutput(
      {
        vault: res.vault,
        referrer: res.referrer,
        to: res.to,
        withdrawnByAsset: formattedWithdrawn,
        txHashes: res.txHashes,
      },
      { allowedPublicHashFields: ['txHashes'] },
    );
  }

  /**
   * Tool #8: `cryptoslip_create_claim_bounty` — Issues a revocable claim bounty slip on Base
   * and returns ONLY a public `?slipId=<id>&vault=<v>` verification link (zero `#` secret in output).
   */
  async createClaimBounty(input: CreateClaimBountyInput): Promise<CreateClaimBountyResult> {
    if (
      input.idempotencyKey !== undefined &&
      !PAYOUT_IDEMPOTENCY_KEY_PATTERN.test(input.idempotencyKey)
    ) {
      throw new PocketSlipError(
        'INVALID_IDEMPOTENCY_KEY: idempotencyKey must be 1 to 64 characters of letters, digits, ".", "_", ":" and "-".',
        'INVALID_IDEMPOTENCY_KEY',
      );
    }

    await this.ensureBooted(
      'cryptoslip_create_claim_bounty (its local claim secret must survive restarts in the state file)',
    );

    const asset = normalizeSdkAsset(input.asset ?? this.activeAsset ?? 'USDC');
    const grossMintUnits = parseAmountUnits(input.amount, asset, input.amountIsAtomic);
    const minUnits = minSlipAmount(asset, this.activeVault);
    if (grossMintUnits < minUnits) {
      throw new PocketSlipError(
        `Amount ${grossMintUnits.toString()} raw ${asset} is below ${this.activeVault} minimum (${minUnits.toString()}).`,
      );
    }

    return this.runPayoutExclusive(() =>
      this.createClaimBountyExclusive(input, asset, grossMintUnits),
    );
  }

  private async createClaimBountyExclusive(
    input: CreateClaimBountyInput,
    asset: SdkAssetSymbol,
    grossMintUnits: bigint,
  ): Promise<CreateClaimBountyResult> {
    this.assertPayoutRequestOpen();
    this.refreshBountiesFromDisk();

    if (input.idempotencyKey) {
      const existing = this.pendingBounties.find((b) => b.idempotencyKey === input.idempotencyKey);
      if (existing) {
        if (
          existing.asset !== asset ||
          existing.amountUnits !== grossMintUnits.toString() ||
          (existing.taskRef ?? undefined) !== (input.taskRef ?? undefined)
        ) {
          throw new PocketSlipError(
            'IDEMPOTENCY_KEY_REUSED: This idempotencyKey belongs to another claim bounty.',
            'IDEMPOTENCY_KEY_REUSED',
          );
        }
        const urls = this.formatPublicBountyVerificationUrls(existing.slipId, existing.vault);
        return this.policy.redactOutput(
          {
            bountyId: existing.bountyId,
            slipId: existing.slipId,
            vault: existing.vault,
            asset: existing.asset,
            amountUnits: existing.amountUnits,
            humanAmount: Number(formatUnits(BigInt(existing.amountUnits), decimalsForAsset(existing.asset))),
            ...urls,
            ...(existing.taskRef ? { taskRef: existing.taskRef } : {}),
            ...(existing.reviewByUnix !== undefined ? { reviewByUnix: existing.reviewByUnix } : {}),
            ...(existing.txHash ? { txHash: existing.txHash } : {}),
            ...(existing.splitTxHash ? { splitTxHash: existing.splitTxHash } : {}),
            status: existing.status,
            replayed: true,
            deliveryNotice:
              'Replayed existing claim bounty. Secret stays in local state; call cryptoslip_settle_claim_bounty when ready.',
          },
          { allowedPublicHashFields: ['txHash', 'splitTxHash'] },
        );
      }
    }

    const { splitTxHash, policySpend } = await this.prepareFundingSplitOrPolicySpend({
      asset,
      grossMintUnits,
      dedupPrefix: 'claim_bounty',
    });

    const signer = this.walletClient
      ? fromViemWalletClient(this.walletClient as unknown as WalletClient)
      : createSlipSignerFromKey(this.operatorPrivateKey);

    const captured: { claimPrivateKey?: Hex } = {};
    const batchRes = await this.customBatchExecutor({
      publicClient: this.publicClient,
      ...(this.walletClient ? { walletClient: this.walletClient } : {}),
      signer,
      paymasterSignerKey: this.operatorPrivateKey,
      useCirclePaymaster: !this.walletClient,
      bundlerUrls: this.transportOverrides.bundlerUrls,
      bundlerFetch: this.transportOverrides.bundlerFetch,
      vault: this.activeVault,
      items: [
        {
          amount: grossMintUnits,
          asset,
          noTakeBack: false,
          grossUpForExitFee: false,
          mode: 'open',
          ...(input.note ? { note: input.note } : {}),
          ...(input.taskRef ? { recipientRef: input.taskRef } : {}),
        },
      ],
      onStatus: (message: string) => this.reportPayoutProgress(message),
      onBeforeBroadcast: (prepared: PreparedBatchPayout) => {
        captured.claimPrivateKey = prepared.slips[0]?.claimPrivateKey;
        if (policySpend) {
          this.commitPolicySpendWithJournal(policySpend);
        }
      },
    });

    const minted = batchRes.mintedSlips[0];
    if (!minted) {
      throw new PocketSlipError(
        'CLAIM_BOUNTY_UNMATCHED: Mint transaction did not yield a confirmed slip record.',
        'CLAIM_BOUNTY_UNMATCHED',
      );
    }

    const secretKey = captured.claimPrivateKey ?? parseSlipUrl(minted.url)?.claimKey;
    if (!secretKey) {
      throw new PocketSlipError(
        'CLAIM_BOUNTY_KEY_MISSING: Minted claim bounty secret could not be captured locally.',
        'CLAIM_BOUNTY_KEY_MISSING',
      );
    }

    const bounty: PocketSlipPendingBounty = {
      bountyId: randomBytes(8).toString('hex'),
      slipId: minted.slipId,
      vault: minted.vault,
      asset: minted.asset,
      amountUnits: minted.grossAmountUnits,
      claimPrivateKey: secretKey,
      claimSigner: getAddress(minted.claimSigner),
      url: minted.url,
      sovereignUrl: minted.sovereignUrl,
      ...(input.taskRef ? { taskRef: input.taskRef } : {}),
      ...(input.reviewByUnix !== undefined ? { reviewByUnix: input.reviewByUnix } : {}),
      ...(input.idempotencyKey ? { idempotencyKey: input.idempotencyKey } : {}),
      createdAt: nowIso(),
      status: 'open',
      txHash: minted.txHash,
      ...(splitTxHash ? { splitTxHash } : {}),
    };

    this.pendingBounties.push(bounty);
    this.knownBountyIds.add(bounty.bountyId);
    if (!this.createdRevocableSlipIds.includes(bounty.slipId)) {
      this.createdRevocableSlipIds.push(bounty.slipId);
    }
    const writeWarning = this.trySyncStateToDisk();
    const urls = this.formatPublicBountyVerificationUrls(bounty.slipId, bounty.vault);

    const out: CreateClaimBountyResult = {
      bountyId: bounty.bountyId,
      slipId: bounty.slipId,
      vault: bounty.vault,
      asset: bounty.asset,
      amountUnits: bounty.amountUnits,
      humanAmount: minted.humanAmount,
      ...urls,
      ...(bounty.taskRef ? { taskRef: bounty.taskRef } : {}),
      ...(bounty.reviewByUnix !== undefined ? { reviewByUnix: bounty.reviewByUnix } : {}),
      txHash: minted.txHash,
      ...(splitTxHash ? { splitTxHash } : {}),
      status: 'open',
      deliveryNotice:
        'Claim secret stays local in the MCP state file (zero secret returned). Share verificationUrl publicly and run cryptoslip_settle_claim_bounty to settle or reclaim.',
      ...(writeWarning ? { warning: writeWarning } : {}),
    };

    return this.policy.redactOutput(out, {
      allowedPublicHashFields: ['txHash', 'splitTxHash'],
    });
  }

  /**
   * Tool #9: `cryptoslip_settle_claim_bounty` — Settles a local claim bounty cleanly without exposing
   * its `#` secret (`pay_address`), releases its private DM link on explicit request (`release_link`),
   * or reclaims it at `0%` fee (`reclaim`, honoring `CRYPTOSLIP_BENEFICIARY_ADDRESS`).
   */
  async settleClaimBounty(input: SettleClaimBountyInput): Promise<SettleClaimBountyResult> {
    const action = input.action ?? 'pay_address';
    if (action === 'reclaim' && input.to !== undefined && input.to.trim() !== '') {
      this.resolveBeneficiaryDestination(input.to);
    }
    if (action === 'release_link') {
      this.policy.assertCanEmitOutboundSlipLink();
    }
    await this.ensureBooted('cryptoslip_settle_claim_bounty');

    return this.runPayoutExclusive(() => this.settleClaimBountyExclusive(input, action));
  }

  private async settleClaimBountyExclusive(
    input: SettleClaimBountyInput,
    action: 'pay_address' | 'release_link' | 'reclaim',
  ): Promise<SettleClaimBountyResult> {
    this.refreshBountiesFromDisk();
    const rawId = String(input.slipId || '').trim();
    const colonIdx = rawId.indexOf(':');
    const wantedVault = colonIdx > 0 ? rawId.slice(0, colonIdx) : undefined;
    const wantedId = colonIdx > 0 ? rawId.slice(colonIdx + 1) : rawId;

    const bounty = this.pendingBounties.find(
      (b) => b.slipId === wantedId && (!wantedVault || b.vault === wantedVault),
    );
    if (!bounty) {
      throw new PocketSlipError(
        `BOUNTY_NOT_FOUND: No locally tracked claim bounty found for slip #${wantedId}.`,
        'BOUNTY_NOT_FOUND',
      );
    }

    if (bounty.status !== 'open') {
      return this.policy.redactOutput(
        {
          bountyId: bounty.bountyId,
          slipId: bounty.slipId,
          vault: bounty.vault,
          asset: bounty.asset,
          action,
          status: bounty.status,
          ...(bounty.settledTo ? { recipient: bounty.settledTo } : {}),
          ...(bounty.settlementTxHash ? { txHash: bounty.settlementTxHash } : {}),
          alreadySettled: true,
        },
        { allowedPublicHashFields: ['txHash'] },
      );
    }

    if (action === 'pay_address') {
      if (!input.recipientAddress || !input.recipientAddress.trim()) {
        throw new PocketSlipError(
          'INVALID_DESTINATION: recipientAddress is required when action is "pay_address".',
          'INVALID_DESTINATION',
        );
      }
      const strictAddr = assertStrictEip55Address(input.recipientAddress.trim());
      const checkedRecipient = this.policy.assertSafeDestination(strictAddr, this.operatorAddress);

      const claimed = await claimSlip({
        publicClient: this.publicClient,
        slipId: bounty.slipId,
        vault: bounty.vault,
        claimSigner: createSlipSignerFromKey(bounty.claimPrivateKey),
        recipient: checkedRecipient,
        mode: 'agent',
        allowHumanRelayInAgentMode: Boolean(this.transportOverrides.relayClient),
        ...(this.walletClient
          ? { walletClient: this.walletClient }
          : { paymasterSignerKey: this.operatorPrivateKey }),
        mutex: this.mutex,
        ...this.transportOverrides,
      });

      bounty.status = 'settled';
      bounty.settledTo = checkedRecipient;
      bounty.settlementTxHash = claimed.txHash;
      bounty.settledAt = nowIso();
      this.createdRevocableSlipIds = this.createdRevocableSlipIds.filter(
        (id) => id !== bounty.slipId,
      );
      this.syncStateToDisk();

      return this.policy.redactOutput(
        {
          bountyId: bounty.bountyId,
          slipId: bounty.slipId,
          vault: bounty.vault,
          asset: bounty.asset,
          action: 'pay_address',
          status: 'settled',
          recipient: checkedRecipient,
          netAmountUnits: claimed.netAmountUnits.toString(),
          txHash: claimed.txHash,
          transportTier: claimed.transportTier,
          deliveryNotice:
            'Paid contributor directly on Base; local claim secret stayed off LLM context.',
        },
        { allowedPublicHashFields: ['txHash'] },
      );
    }

    if (action === 'release_link') {
      this.policy.assertCanEmitOutboundSlipLink();
      bounty.status = 'settled';
      bounty.settledAt = nowIso();
      this.createdRevocableSlipIds = this.createdRevocableSlipIds.filter(
        (id) => id !== bounty.slipId,
      );
      this.syncStateToDisk();

      return this.policy.redactOutput(
        {
          bountyId: bounty.bountyId,
          slipId: bounty.slipId,
          vault: bounty.vault,
          asset: bounty.asset,
          action: 'release_link',
          status: 'settled',
          amountUnits: bounty.amountUnits,
          outboundSlipUrl: bounty.url,
          sovereignSlipUrl: bounty.sovereignUrl,
          deliveryNotice:
            'Deliver outboundSlipUrl strictly inside a private DM to the verified contributor.',
        },
        {
          allowOutboundSlipLink: true,
          outboundFields: ['outboundSlipUrl', 'sovereignSlipUrl'],
        },
      );
    }

    const reclaimed = await this.reclaimUnclaimedExclusive({
      slipId: bounty.slipId,
      to: input.to,
    });
    bounty.status = 'reclaimed';
    bounty.settledAt = nowIso();
    this.syncStateToDisk();

    return {
      bountyId: bounty.bountyId,
      slipId: bounty.slipId,
      vault: bounty.vault,
      asset: bounty.asset,
      action: 'reclaim',
      status: 'reclaimed',
      ...(typeof reclaimed.recipient === 'string' ? { recipient: reclaimed.recipient as Address } : {}),
      ...(typeof reclaimed.refundedAmountUnits === 'string'
        ? { refundedAmountUnits: reclaimed.refundedAmountUnits }
        : {}),
      ...(typeof reclaimed.feeUnits === 'string' ? { feeUnits: reclaimed.feeUnits } : {}),
      ...(typeof reclaimed.txHash === 'string' ? { txHash: reclaimed.txHash as Hex } : {}),
      ...(typeof reclaimed.sweepTxHash === 'string'
        ? { sweepTxHash: reclaimed.sweepTxHash as Hex }
        : {}),
      ...(typeof reclaimed.transportTier === 'string'
        ? { transportTier: reclaimed.transportTier }
        : {}),
    };
  }

  /**
   * Tool #10: `cryptoslip_compound_referrals` — Converts accumulated `referralCredits` directly
   * into active tracked PocketSlip UTXO(s) at `0%` fee (`claimReferralAsSlip`) without leaving the protocol.
   */
  async compoundReferrals(input?: {
    assets?: readonly AnyAssetSymbol[];
  }): Promise<CompoundReferralsResult> {
    this.assertKeyWillSurvive(
      'cryptoslip_compound_referrals (new slip keys must survive restarts in the state file)',
    );
    await this.ensureBooted('cryptoslip_compound_referrals');

    return this.runPayoutExclusive(async () => {
      // Respect BoundedAgentPolicy per-minute rate limit even for internal compounding.
      this.policy.authorizeAndRecordSpend({
        amount: 0n,
        asset: this.activeAsset,
        recipient: this.operatorAddress,
        allowInternalRecipient: this.operatorAddress,
      });

      const res = await claimReferralAsSlip({
        publicClient: this.publicClient,
        referrer: this.operatorAddress,
        assets: input?.assets ?? ['USDC', 'cbBTC', 'ETH', 'NARA'],
        vault: this.activeVault,
        ...(this.walletClient ? { walletClient: this.walletClient } : {}),
        paymasterSignerKey: this.operatorPrivateKey,
        useCirclePaymaster: !this.walletClient,
        bundlerUrls: this.transportOverrides.bundlerUrls,
        bundlerFetch: this.transportOverrides.bundlerFetch,
      });

      const affectedAssets = new Set<SdkAssetSymbol>();
      for (const created of res.createdSlips) {
        const slipIdStr = created.slipId.toString();
        this.upsertTrackedSlip({
          slipId: slipIdStr,
          vault: created.vault,
          asset: created.asset,
          amountUnits: created.amount.toString(),
          claimPrivateKey: created.claimPrivateKey,
          claimSigner: created.claimSigner,
        });
        affectedAssets.add(created.asset);
        if (!this.activeSlipId) {
          this.activeSlipId = slipIdStr;
          this.activeVault = created.vault;
          this.activeAsset = created.asset;
          this.activeClaimPrivateKey = created.claimPrivateKey;
          this.activeClaimSigner = created.claimSigner;
        }
      }

      const writeWarning = this.trySyncStateToDisk();
      const consolidatedByAsset: Partial<Record<SdkAssetSymbol, boolean>> = {};
      for (const asset of affectedAssets) {
        const c = await this.consolidateTrackedSlipsIfNeeded(asset);
        consolidatedByAsset[asset] = c.consolidated;
      }

      const skippedOut: Partial<Record<SdkAssetSymbol, string>> = {};
      for (const [k, v] of Object.entries(res.skippedBelowMinimumByAsset)) {
        if (v !== undefined) skippedOut[k as SdkAssetSymbol] = v.toString();
      }

      return this.policy.redactOutput(
        {
          vault: res.vault,
          referrer: res.referrer,
          compoundedSlips: res.createdSlips.map((s) => ({
            slipId: s.slipId.toString(),
            asset: s.asset,
            amountUnits: s.amount.toString(),
            claimSigner: s.claimSigner,
            ...(s.txHash ? { txHash: s.txHash } : {}),
          })),
          skippedBelowMinimumByAsset: skippedOut,
          txHashes: res.txHashes,
          consolidatedByAsset,
          autoConsolidateDisabled: this.disableAutoConsolidate,
          activeSlipCount: this.trackedSlips.length > 0 ? this.trackedSlips.length : this.activeSlipId ? 1 : 0,
          ...(writeWarning ? { warning: writeWarning } : {}),
        },
        { allowedPublicHashFields: ['txHashes'] },
      );
    });
  }
}
