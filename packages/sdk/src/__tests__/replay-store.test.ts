import { describe, expect, it } from 'vitest';
import {
  ReplayStoreFullError,
  acquireAll,
  createInMemoryPaymentReplayStore,
  getProcessReplayStore,
  releaseAllLeases,
  type PaymentReplayStore,
} from '../replayStore.js';

function makeRng(seed: number) {
  let state = seed >>> 0;
  return () => {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    return state >>> 0;
  };
}

describe('@cryptoslip/sdk/replayStore — Invariants, Non-Eviction & Sorted acquireAll', () => {
  it('enforces lease ownership, TTL expiry, non-evicting ReplayStoreFullError, and sorted acquireAll rollback', async () => {
    let now = 1_795_000_000;
    const store = createInMemoryPaymentReplayStore({ maxEntries: 3, nowSec: () => now });
    expect(store.scope).toBe('process');
    expect(store.retainedSinceSec).toBe(now);

    const a1 = await store.tryAcquire('Key-A', { leaseSec: 10 });
    expect(a1.state).toBe('acquired');
    if (a1.state !== 'acquired') throw new Error('expected acquired');

    // Case-insensitive duplicate while leased -> in_flight
    expect(await store.tryAcquire('key-a', { leaseSec: 10 })).toEqual({ state: 'in_flight' });

    // Wrong lease cannot release or commit
    await store.release('key-a', 'wrong-lease');
    expect(
      await store.commit('key-a', 'wrong-lease', { status: 'served', at: now }, { ttlSec: 60 }),
    ).toBe(false);
    expect(await store.tryAcquire('key-a', { leaseSec: 10 })).toEqual({ state: 'in_flight' });

    // Correct lease commits -> settled until TTL expires
    expect(
      await store.commit('key-a', a1.lease, { status: 'served', at: now, purpose: 't1' }, { ttlSec: 60 }),
    ).toBe(true);
    const settled = await store.tryAcquire('key-a', { leaseSec: 10 });
    expect(settled.state).toBe('settled');

    // Fill capacity (3 live entries) -> 4th throws ReplayStoreFullError (NEVER evicts settled!)
    const b1 = await store.tryAcquire('key-b', { leaseSec: 10 });
    const c1 = await store.tryAcquire('key-c', { leaseSec: 10 });
    expect(b1.state).toBe('acquired');
    expect(c1.state).toBe('acquired');
    await expect(store.tryAcquire('key-d', { leaseSec: 10 })).rejects.toThrow(ReplayStoreFullError);

    // key-a is STILL remembered (not evicted!)
    expect((await store.tryAcquire('key-a', { leaseSec: 10 })).state).toBe('settled');

    // Advance past key-b/c lease expiry (10s) -> pruned on next acquire, key-a still settled until 60s
    now += 15;
    const d1 = await store.tryAcquire('key-d', { leaseSec: 10 });
    expect(d1.state).toBe('acquired');
    expect((await store.tryAcquire('key-a', { leaseSec: 10 })).state).toBe('settled');

    // Advance past key-a TTL (60s) -> expires cleanly
    now += 50;
    const a2 = await store.tryAcquire('key-a', { leaseSec: 10 });
    expect(a2.state).toBe('acquired');
    if (a2.state === 'acquired') await store.release('key-a', a2.lease);

    // acquireAll sorts keys and rolls back earlier leases on conflict
    const store2 = createInMemoryPaymentReplayStore({ maxEntries: 10, nowSec: () => now });
    const hold = await store2.tryAcquire('k2', { leaseSec: 30 });
    expect(hold.state).toBe('acquired');
    const conflict = await acquireAll(store2, ['k3', 'k1', 'k2', 'k1'], 30);
    expect(conflict).toEqual({ state: 'in_flight', conflictKey: 'k2' });
    // k1 must have been rolled back!
    const k1Free = await store2.tryAcquire('k1', { leaseSec: 30 });
    expect(k1Free.state).toBe('acquired');
    if (k1Free.state === 'acquired') await releaseAllLeases(store2, [{ key: 'k1', lease: k1Free.lease }]);

    // Process singleton returns identical instance across calls
    expect(getProcessReplayStore()).toBe(getProcessReplayStore());
  });

  it('property test (seed 0x91b30001, 250 random interleavings): single live lease, valid-lease-only commit, zero premature eviction', async () => {
    const rng = makeRng(0x91b30001);
    let now = 1_795_500_000;
    const keys = ['k0', 'k1', 'k2', 'k3'];
    const store: PaymentReplayStore = createInMemoryPaymentReplayStore({
      maxEntries: 3,
      nowSec: () => now,
    });

    const oracle = new Map<
      string,
      { kind: 'lease'; lease: string; exp: number } | { kind: 'settled'; exp: number }
    >();
    const activeCallers: Array<{ key: string; lease: string }> = [];

    for (let step = 0; step < 250; step++) {
      const action = rng() % 5;
      const key = keys[rng() % keys.length]!;

      if (action === 0) {
        now += rng() % 13;
        for (const [k, v] of oracle) {
          if (v.exp <= now) oracle.delete(k);
        }
      } else if (action === 1 || action === 2) {
        const leaseSec = 5 + (rng() % 15);
        const cur = oracle.get(key);
        if (cur && cur.exp <= now) oracle.delete(key);
        const liveCur = oracle.get(key);

        if (!liveCur && oracle.size >= 3) {
          await expect(store.tryAcquire(key, { leaseSec })).rejects.toThrow(ReplayStoreFullError);
        } else {
          const res = await store.tryAcquire(key, { leaseSec });
          if (liveCur?.kind === 'settled') {
            expect(res.state).toBe('settled');
          } else if (liveCur?.kind === 'lease') {
            expect(res.state).toBe('in_flight');
          } else {
            expect(res.state).toBe('acquired');
            if (res.state === 'acquired') {
              oracle.set(key, { kind: 'lease', lease: res.lease, exp: now + leaseSec });
              activeCallers.push({ key, lease: res.lease });
            }
          }
        }
      } else if (action === 3 && activeCallers.length > 0) {
        const pick = activeCallers[rng() % activeCallers.length]!;
        const ttlSec = 20 + (rng() % 30);
        const cur = oracle.get(pick.key);
        if (cur && cur.exp <= now) oracle.delete(pick.key);
        const liveCur = oracle.get(pick.key);
        const shouldCommit = liveCur?.kind === 'lease' && liveCur.lease === pick.lease;

        const ok = await store.commit(pick.key, pick.lease, { status: 'served', at: now }, { ttlSec });
        expect(ok).toBe(shouldCommit);
        if (ok) {
          oracle.set(pick.key, { kind: 'settled', exp: now + ttlSec });
        }
      } else if (activeCallers.length > 0) {
        const pick = activeCallers[rng() % activeCallers.length]!;
        const cur = oracle.get(pick.key);
        if (cur && cur.exp <= now) oracle.delete(pick.key);
        const liveCur = oracle.get(pick.key);
        await store.release(pick.key, pick.lease);
        if (liveCur?.kind === 'lease' && liveCur.lease === pick.lease) {
          oracle.delete(pick.key);
        }
      }
    }
  });
});
