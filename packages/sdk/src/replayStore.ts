import type { Hex } from 'viem';
import type { PaymentReceiptBundleV1 } from './receipts.js';

export interface PaymentReplayRecord {
  status: 'served' | 'pending';
  path?: 'A' | 'B' | 'C';
  paymentKey?: string;
  txHash?: Hex;
  receipt?: PaymentReceiptBundleV1;
  orderId?: string;
  resumeTokenHash?: Hex;
  /** Unix timestamp in seconds when the record was written. */
  at: number;
  purpose?: string;
}

export type ReplayAcquireResult =
  | { state: 'acquired'; lease: string }
  | { state: 'in_flight' }
  | { state: 'settled'; record: PaymentReplayRecord };

/**
 * Atomic single-key replay and concurrency store used by `withCryptoSlip`, `redeemPaymentReceipt`,
 * and `issueRefundSlip`.
 *
 * Implement this interface on durable shared storage in production:
 * - **SQL:** store `(key PRIMARY KEY, state, lease, record_json, expires_at)`. `tryAcquire` inserts
 *   or updates an expired row atomically; `commit` executes `UPDATE ... WHERE key = ? AND lease = ? AND state = 'lease' AND expires_at > now`
 *   and returns `rowsAffected === 1`; `release` deletes only `WHERE key = ? AND lease = ? AND state = 'lease'`.
 * - **Key-value / Redis:** `tryAcquire` uses conditional set-if-absent (`SET key payload NX EX leaseSec`)
 *   and inspects existing state on miss; `commit` and `release` compare the stored lease token atomically
 *   (Lua script / CAS transaction) before writing or deleting.
 *
 * **Deployment invariants (cannot be verified by the SDK):**
 * 1. A store declaring `scope: 'shared'` MUST be shared by every process/instance serving the merchant
 *    and MUST survive restarts for at least the full configured TTL.
 * 2. Two distinct services sharing one `merchantAddress` MUST share one `PaymentReplayStore` (otherwise
 *    one on-chain payment could unlock both services via `X-Payment-Tx`).
 */
export interface PaymentReplayStore {
  /**
   * `'process'`: memory of one process only.
   * `'shared'`: every process serving this merchant uses the same store and it survives restarts.
   */
  readonly scope: 'process' | 'shared';
  /**
   * Unix seconds since which this store remembers everything.
   * Undefined for a durable shared store that keeps entries for their full TTL.
   */
  readonly retainedSinceSec?: number;
  /**
   * Atomic: if the key is settled and not expired, return `'settled'`; if leased and not expired,
   * return `'in_flight'`; otherwise take a new lease for `leaseSec` seconds.
   */
  tryAcquire(key: string, opts: { leaseSec: number }): Promise<ReplayAcquireResult>;
  /**
   * Atomic compare-and-set: succeeds only while `lease` still holds an unexpired lease on `key`;
   * stores `record` for `ttlSec` seconds and returns `true`, or returns `false` if the lease was lost.
   */
  commit(
    key: string,
    lease: string,
    record: PaymentReplayRecord,
    opts: { ttlSec: number },
  ): Promise<boolean>;
  /** Deletes the lease only if `lease` still holds `key`. */
  release(key: string, lease: string): Promise<void>;
}

export class ReplayStoreFullError extends Error {
  readonly code = 'REPLAY_STORE_FULL' as const;

  constructor(maxEntries: number) {
    super(`Payment replay store reached its capacity of ${maxEntries} live entries`);
    this.name = 'ReplayStoreFullError';
  }
}

export interface InMemoryPaymentReplayStoreOptions {
  /** Maximum live entries held before refusing new acquisitions with `ReplayStoreFullError` (`default: 100_000`). */
  maxEntries?: number;
  /** Optional deterministic clock returning current Unix timestamp in seconds. */
  nowSec?: () => number;
}

type InMemoryEntry =
  | { kind: 'lease'; lease: string; expiresAt: number }
  | { kind: 'settled'; record: PaymentReplayRecord; expiresAt: number };

let leaseSeq = 0;

function generateLeaseToken(): string {
  leaseSeq += 1;
  const bytes = new Uint8Array(16);
  if (typeof globalThis.crypto?.getRandomValues === 'function') {
    globalThis.crypto.getRandomValues(bytes);
  } else {
    const now = Date.now();
    for (let i = 0; i < bytes.length; i++) {
      bytes[i] = ((now >>> ((i % 4) * 8)) ^ (leaseSeq * 31 + i * 17)) & 0xff;
    }
  }
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += (bytes[i] ?? 0).toString(16).padStart(2, '0');
  }
  return `ls_${leaseSeq.toString(36)}_${hex}`;
}

function normalizeStoreKey(raw: string): string {
  const key = String(raw ?? '').trim().toLowerCase();
  if (!key) {
    throw new Error('PaymentReplayStore key must be a non-empty string');
  }
  return key;
}

/**
 * Protects one process only. A restart forgets everything, and a second process does not see it.
 *
 * Settled entries are never evicted before their TTL expires; when live entries reach `maxEntries`,
 * `tryAcquire` throws `ReplayStoreFullError` so callers fail closed (`503`) rather than forgetting
 * redeemed payments.
 */
export function createInMemoryPaymentReplayStore(
  options?: InMemoryPaymentReplayStoreOptions,
): PaymentReplayStore {
  const rawMax = options?.maxEntries ?? 100_000;
  if (!Number.isSafeInteger(rawMax) || rawMax < 1) {
    throw new RangeError('In-memory replay store maxEntries must be a positive safe integer');
  }
  const maxEntries = rawMax;
  const nowFn = options?.nowSec ?? (() => Math.floor(Date.now() / 1000));
  const retainedSinceSec = Math.floor(nowFn());
  const entries = new Map<string, InMemoryEntry>();

  function pruneExpired(now: number): void {
    for (const [k, entry] of entries) {
      if (entry.expiresAt <= now) {
        entries.delete(k);
      }
    }
  }

  return {
    scope: 'process',
    retainedSinceSec,

    async tryAcquire(rawKey: string, opts: { leaseSec: number }): Promise<ReplayAcquireResult> {
      const key = normalizeStoreKey(rawKey);
      const leaseSec = opts?.leaseSec;
      if (typeof leaseSec !== 'number' || !Number.isFinite(leaseSec) || leaseSec <= 0) {
        throw new RangeError('tryAcquire leaseSec must be a positive finite number');
      }
      const now = nowFn();
      const existing = entries.get(key);
      if (existing) {
        if (existing.expiresAt <= now) {
          entries.delete(key);
        } else if (existing.kind === 'settled') {
          return { state: 'settled', record: existing.record };
        } else {
          return { state: 'in_flight' };
        }
      }

      if (entries.size >= maxEntries) {
        pruneExpired(now);
      }
      if (entries.size >= maxEntries) {
        throw new ReplayStoreFullError(maxEntries);
      }

      const lease = generateLeaseToken();
      entries.set(key, { kind: 'lease', lease, expiresAt: now + leaseSec });
      return { state: 'acquired', lease };
    },

    async commit(
      rawKey: string,
      lease: string,
      record: PaymentReplayRecord,
      opts: { ttlSec: number },
    ): Promise<boolean> {
      const key = normalizeStoreKey(rawKey);
      const ttlSec = opts?.ttlSec;
      if (typeof ttlSec !== 'number' || !Number.isFinite(ttlSec) || ttlSec <= 0) {
        throw new RangeError('commit ttlSec must be a positive finite number');
      }
      const now = nowFn();
      const existing = entries.get(key);
      if (!existing || existing.kind !== 'lease' || existing.lease !== lease) {
        return false;
      }
      if (existing.expiresAt <= now) {
        entries.delete(key);
        return false;
      }
      entries.set(key, { kind: 'settled', record, expiresAt: now + ttlSec });
      return true;
    },

    async release(rawKey: string, lease: string): Promise<void> {
      const key = normalizeStoreKey(rawKey);
      const existing = entries.get(key);
      if (existing && existing.kind === 'lease' && existing.lease === lease) {
        entries.delete(key);
      }
    },
  };
}

let processReplayStoreSingleton: PaymentReplayStore | null = null;

/**
 * Returns the module-level in-memory replay store shared by all tollbooths in the current process
 * when no custom `replayStore` is supplied.
 */
export function getProcessReplayStore(): PaymentReplayStore {
  if (!processReplayStoreSingleton) {
    processReplayStoreSingleton = createInMemoryPaymentReplayStore();
  }
  return processReplayStoreSingleton;
}

export interface AcquiredStoreLease {
  key: string;
  lease: string;
}

export type AcquireAllResult =
  | { state: 'acquired'; leases: AcquiredStoreLease[] }
  | { state: 'in_flight'; conflictKey: string }
  | { state: 'settled'; conflictKey: string; record: PaymentReplayRecord };

/**
 * Best-effort release of acquired store leases (used on rollback/error paths).
 */
export async function releaseAllLeases(
  store: PaymentReplayStore,
  leases: readonly AcquiredStoreLease[],
  onError?: (err: unknown, info: { code: string }) => void,
): Promise<void> {
  for (let i = leases.length - 1; i >= 0; i--) {
    const item = leases[i];
    if (!item) continue;
    try {
      await store.release(item.key, item.lease);
    } catch (err) {
      onError?.(err, { code: 'replay_store_release_failed' });
    }
  }
}

/**
 * Acquires a sorted, deduplicated list of keys one-by-one in deterministic lexicographical order
 * (preventing deadlocks). On the first refusal or thrown error, releases every already-acquired
 * lease before returning or rethrowing.
 */
export async function acquireAll(
  store: PaymentReplayStore,
  rawKeys: readonly string[],
  leaseSec: number,
  onError?: (err: unknown, info: { code: string }) => void,
): Promise<AcquireAllResult> {
  const keys = [...new Set(rawKeys.map((k) => String(k ?? '').trim().toLowerCase()).filter(Boolean))].sort();
  if (keys.length === 0) {
    throw new Error('acquireAll requires at least one non-empty store key');
  }

  const acquired: AcquiredStoreLease[] = [];
  try {
    for (const key of keys) {
      const outcome = await store.tryAcquire(key, { leaseSec });
      if (outcome.state === 'acquired') {
        acquired.push({ key, lease: outcome.lease });
        continue;
      }
      await releaseAllLeases(store, acquired, onError);
      if (outcome.state === 'settled') {
        return { state: 'settled', conflictKey: key, record: outcome.record };
      }
      return { state: 'in_flight', conflictKey: key };
    }
    return { state: 'acquired', leases: acquired };
  } catch (err) {
    await releaseAllLeases(store, acquired, onError);
    throw err;
  }
}
