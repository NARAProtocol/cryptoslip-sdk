// The three safety rules of the payout journal (run sdk-mcp-2026-11-22, fix group 1, lane B2; plan 3.1 B items 7 to 9).
// Item 7: a key is never deleted because a chain read found nothing. Item 8: a returned batch keeps its keys for 24
// hours, with or without an explicit idempotencyKey. Item 9: two processes on one state file do not drop each other's
// journal (a lock file and a merge on every write, and the side that loses the race for the first file adopts the
// winner's journal). The routes of F-CLIENT-202 and F-CLIENT-222 that these rules close are in their route files.
//
// The real executeBatchPayoutSlips runs against the payout model of Base in laneB-harness.ts. No network.
import fs from 'node:fs';
import path from 'node:path';
import { inspect } from 'node:util';
import { Worker } from 'node:worker_threads';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { generatePrivateKey } from 'viem/accounts';
import { PocketSlipVault } from '../../pocketSlip.js';
import {
  connect,
  createPayoutChain,
  hideSlipsFromReads,
  journalEntries,
  keyAddressesIn,
  payoutVault,
  readState,
  removeTempDirs,
  secretsOf,
  slipsWithoutKey,
  tempStatePath,
  toolBody,
  type PayoutChain,
  type PayoutChainOptions,
} from './laneB-harness.js';

const chains: PayoutChain[] = [];
const track = (opts: PayoutChainOptions = {}): PayoutChain => {
  const chain = createPayoutChain(opts);
  chains.push(chain);
  return chain;
};
afterEach(() => {
  vi.restoreAllMocks();
  for (const c of chains.splice(0)) c.restore();
  removeTempDirs();
});

const DAY_MS = 24 * 60 * 60 * 1000;
const errorText = (err: unknown): string => `${String(err)} ${JSON.stringify(err)} ${inspect(err, { depth: 5, showHidden: true })}`;

describe('plan 3.1 B item 7: a key is never deleted because a chain read found nothing', () => {
  it('plan 3.1 B item 7: a node that answers "no such slip" after the deadline cannot make the server drop a key; the batch no longer blocks its intent, status counts it without a key, and it leaves after 30 days', async () => {
    const chain = track({ receipt: (n) => (n === 0 ? 'reject' : 'ok') });
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    const { client, close } = await connect(vault);
    const args = {
      items: [
        { amount: '0.50', noTakeBack: true, recipientRef: 'lied-about' },
        { amount: '0.60' },
        { amount: '0.70', mode: 'code' },
      ],
    };
    const first = toolBody(await client.callTool({ name: 'cryptoslip_batch_payout', arguments: args }));
    expect(first.errorCode).toBe('PAYOUT_INCOMPLETE');
    const landed = chain.payoutSlips();
    expect(landed).toHaveLength(3);
    const oldBatchId = journalEntries(statePath)[0]!.batchId;
    const secretFields = (e: Record<string, unknown>) => [e.index, e.claimPrivateKey, e.claimCode, e.codeSalt];
    const oldSecrets = journalEntries(statePath).map(secretFields);
    expect(oldSecrets.flat().filter((v) => typeof v === 'string').length).toBeGreaterThanOrEqual(4);

    // The slips exist, but the node says they do not, and the authorisation's deadline has passed.
    const tellTruth = hideSlipsFromReads(chain, landed.map((r) => r.slipId));
    chain.advance(2 * 60 * 60 * 1000);
    const second = toolBody(await client.callTool({ name: 'cryptoslip_batch_payout', arguments: args }));
    // The held batch no longer blocks its intent: the call is a new payout.
    expect(second.replayed).toBeUndefined();
    expect(second.count).toBe(3);
    expect(chain.executorCalls()).toBe(2);

    // No entry of the first batch left the state file, and each is marked as not found.
    const kept = journalEntries(statePath).filter((e) => e.batchId === oldBatchId);
    expect(kept.map((e) => e.index)).toEqual([0, 1, 2]);
    for (const e of kept) {
      expect(e.state).toBe('held');
      expect(e.slipId).toBeUndefined();
      expect(Number.isFinite(Date.parse(String(e.notFoundAt)))).toBe(true);
    }
    // Each key, code and salt of the first batch is still there, unchanged.
    expect(kept.map(secretFields)).toEqual(oldSecrets);

    // Status counts the kept entries apart from the held ones, and shows no key, code, salt or link.
    const statusRes = await client.callTool({ name: 'cryptoslip_status', arguments: {} });
    const held = toolBody(statusRes).heldPayouts as Record<string, unknown>;
    expect(held).toMatchObject({ batches: 0, slips: 0, notFoundSlips: 3 });
    const statusText = JSON.stringify(statusRes).toLowerCase();
    for (const s of secretsOf(readState(statePath))) expect(statusText).not.toContain(s);
    expect(statusText).not.toContain('#startapp');
    expect(keyAddressesIn(statusText).size).toBe(0);

    // Another call with the same arguments: the delivered second batch is not replayed without a key, and the kept
    // entries still do not block. It is a third payout, as for any delivered answer.
    const third = toolBody(await client.callTool({ name: 'cryptoslip_batch_payout', arguments: args }));
    expect(third.replayed).toBeUndefined();
    expect(chain.executorCalls()).toBe(3);

    // 30 days after the scan they leave; one day before, they are still there.
    chain.advance(29 * DAY_MS);
    await vault.getStatus();
    expect(journalEntries(statePath).filter((e) => e.batchId === oldBatchId)).toHaveLength(3);
    chain.advance(DAY_MS + 60_000);
    await vault.getStatus();
    expect(journalEntries(statePath)).toEqual([]);
    tellTruth();
    await close();
  });

  it('plan 3.1 B item 7: pay_human whose slip the node hides after the deadline keeps its key on disk, and a restarted server still counts it', async () => {
    const chain = track({ receipt: (n) => (n === 0 ? 'reject' : 'ok') });
    const statePath = tempStatePath();
    const walletKey = generatePrivateKey();
    const { vault } = payoutVault(chain, { stateFilePath: statePath, walletKey });
    const args = { amount: '1.00', noTakeBack: true, recipientLabel: 'hidden' };
    await expect(vault.payHuman(args)).rejects.toMatchObject({ code: 'PAYOUT_INCOMPLETE' });
    const [slip] = chain.payoutSlips();
    hideSlipsFromReads(chain, [slip!.slipId]);
    chain.advance(2 * 60 * 60 * 1000);
    const again = await vault.payHuman(args);
    expect(again.replayed).toBeUndefined();
    expect(chain.executorCalls()).toBe(2);
    // The first slip's key is still in the file, though the node said the slip does not exist.
    expect(keyAddressesIn(readState(statePath))).toContain(slip!.claimSigner.toLowerCase());

    const restarted = payoutVault(chain, { stateFilePath: statePath, walletKey }).vault;
    const status = await restarted.getStatus();
    expect(status.heldPayouts).toMatchObject({ slips: 0, notFoundSlips: 1 });
  });
});

describe('plan 3.1 B item 8: a returned batch keeps its keys for 24 hours', () => {
  it('plan 3.1 B item 8: a batch returned without an explicit idempotencyKey keeps its keys in the state file and leaves after 24 hours; an identical second call is still a new payout, and an explicit key is still replayed', async () => {
    const chain = track();
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    const { client, close } = await connect(vault);
    const plain = { amount: '1.00', noTakeBack: true, recipientLabel: 'kept-a-day' };
    const a = toolBody(await client.callTool({ name: 'cryptoslip_pay_human', arguments: plain }));
    expect(a.replayed).toBeUndefined();
    // Handed back to an open request, but the answer can still be lost on its way: the key stays on disk.
    const afterA = journalEntries(statePath);
    expect(afterA.map((e) => [e.state, e.explicitIntentKey])).toEqual([['returned', false]]);
    expect(keyAddressesIn(readState(statePath))).toContain(chain.payoutSlips()[0]!.claimSigner.toLowerCase());

    // Replay rules do not change: without a key, the same arguments after a delivered answer are a new payout.
    const b = toolBody(await client.callTool({ name: 'cryptoslip_pay_human', arguments: plain }));
    expect(b.replayed).toBeUndefined();
    expect(b.slipId).not.toBe(a.slipId);
    expect(chain.executorCalls()).toBe(2);
    const batchArgs = { items: [{ amount: '0.50' }, { amount: '0.50', noTakeBack: true }] };
    const batch = toolBody(await client.callTool({ name: 'cryptoslip_batch_payout', arguments: batchArgs }));
    expect(batch.count).toBe(2);
    const batchAgain = toolBody(await client.callTool({ name: 'cryptoslip_batch_payout', arguments: batchArgs }));
    expect(batchAgain.replayed).toBeUndefined();
    expect(chain.executorCalls()).toBe(4);
    // With a key, the same key gets the same link again.
    const keyed = { amount: '1.00', idempotencyKey: 'b2-item-8' };
    const c = toolBody(await client.callTool({ name: 'cryptoslip_pay_human', arguments: keyed }));
    const d = toolBody(await client.callTool({ name: 'cryptoslip_pay_human', arguments: keyed }));
    expect(d.replayed).toBe(true);
    expect(d.outboundSlipUrl).toBe(c.outboundSlipUrl);
    expect(chain.executorCalls()).toBe(5);

    // Every slip minted so far has its key in the file, and none is counted as held.
    expect(journalEntries(statePath).every((e) => e.state === 'returned')).toBe(true);
    expect(journalEntries(statePath)).toHaveLength(7);
    expect(slipsWithoutKey(chain, readState(statePath))).toEqual([]);
    expect((await vault.getStatus()).heldPayouts.slips).toBe(0);

    chain.advance(23 * 60 * 60 * 1000);
    await vault.getStatus();
    expect(journalEntries(statePath)).toHaveLength(7);
    chain.advance(61 * 60 * 1000);
    await vault.getStatus();
    expect(journalEntries(statePath)).toEqual([]);
    expect(secretsOf(readState(statePath))).toEqual([]);
    await close();
  });
});

describe('plan 3.1 B item 9: two processes on one state file do not drop each other\'s journal', () => {
  it('plan 3.1 B item 9: the server that loses the race for the first state file adopts the winner\'s pendingMints: it counts them, and a retry through it replays the payout instead of paying again', async () => {
    const chain = track({ receipt: (n) => (n === 0 ? 'reject' : 'ok') });
    const statePath = tempStatePath();
    const walletKey = generatePrivateKey();
    // Both are built before any state file exists, so each makes its own operator key.
    const late = payoutVault(chain, { stateFilePath: statePath, walletKey }).vault;
    const first = payoutVault(chain, { stateFilePath: statePath, walletKey }).vault;
    const args = { amount: '1.00', noTakeBack: true, recipientLabel: 'race' };
    await expect(first.payHuman(args)).rejects.toMatchObject({ code: 'PAYOUT_INCOMPLETE' });
    expect(journalEntries(statePath)).toHaveLength(1);

    // `late` boots now, finds the file of `first`, and loses the race for it.
    const status = await late.getStatus();
    expect(status.heldPayouts.slips).toBe(1);
    const body = await late.payHuman(args);
    expect(body.replayed).toBe(true);
    expect(chain.executorCalls()).toBe(1);
    expect(slipsWithoutKey(chain, readState(statePath), body.outboundSlipUrl)).toEqual([]);
  });

  it('plan 3.1 B item 9, lock: a write waits while another process holds the lock file, then writes under its own lock and removes it', async () => {
    const chain = track();
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    await vault.getStatus();
    const lockPath = `${statePath}.lock`;
    fs.writeFileSync(lockPath, 'held-by-another-process', { flag: 'wx' });
    // The other process: a worker thread that frees the lock 400 ms after this thread starts its write.
    const cell = new Int32Array(new SharedArrayBuffer(8));
    const worker = new Worker(
      `const { workerData } = require('node:worker_threads');
       const fs = require('node:fs');
       const cell = workerData.cell;
       Atomics.store(cell, 0, 1); Atomics.notify(cell, 0);
       Atomics.wait(cell, 1, 0, 20000);
       Atomics.wait(cell, 0, 1, 400);
       fs.unlinkSync(workerData.lockPath);`,
      { eval: true, workerData: { cell, lockPath } },
    );
    try {
      expect(Atomics.wait(cell, 0, 0, 20_000)).not.toBe('timed-out');
      Atomics.store(cell, 1, 1);
      Atomics.notify(cell, 1);
      const t0 = performance.now();
      (vault as unknown as { syncStateToDisk(): void }).syncStateToDisk();
      expect(performance.now() - t0).toBeGreaterThanOrEqual(300);
      expect(fs.existsSync(lockPath)).toBe(false);
    } finally {
      await worker.terminate();
    }
  }, 45_000);

  it('plan 3.1 B item 9, lock: while a fresh lock of another process stays held, a payout fails cleanly with STATE_FILE_BUSY before its send; the file and the other lock are untouched, and the error holds no key', async () => {
    const chain = track();
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    await vault.getStatus();
    const lockPath = `${statePath}.lock`;
    const before = readState(statePath);
    fs.writeFileSync(lockPath, 'held-by-another-process', { flag: 'wx' });
    const err = await vault.payHuman({ amount: '1.00', noTakeBack: true, recipientLabel: 'busy' }).then(
      () => null,
      (e: unknown) => e,
    );
    expect(err).toMatchObject({ code: 'STATE_FILE_BUSY' });
    expect(chain.mintSends()).toBe(0);
    expect(chain.payoutSlips()).toEqual([]);
    expect(readState(statePath)).toBe(before);
    expect(fs.readFileSync(lockPath, 'utf8')).toBe('held-by-another-process');
    const text = errorText(err);
    expect(keyAddressesIn(text).size).toBe(0);
    expect(text).not.toContain('#startapp');
    fs.unlinkSync(lockPath);
  }, 45_000);

  it('plan 3.1 B item 9, lock: a lock older than 30 seconds is taken over with one line on stderr that holds no key, and the payout goes on', async () => {
    const chain = track();
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    await vault.getStatus();
    const lockPath = `${statePath}.lock`;
    fs.writeFileSync(lockPath, 'left-by-a-stopped-process', { flag: 'wx' });
    const old = new Date(Date.now() - 60_000);
    fs.utimesSync(lockPath, old, old);
    const lines: string[] = [];
    vi.spyOn(process.stderr, 'write').mockImplementation(((chunk: unknown) => {
      lines.push(String(chunk));
      return true;
    }) as typeof process.stderr.write);
    const out = await vault.payHuman({ amount: '1.00', noTakeBack: true, recipientLabel: 'stale-lock' });
    vi.mocked(process.stderr.write).mockRestore();
    expect(out.slipId).toBeTruthy();
    const takeover = lines.filter((l) => /lock/i.test(l));
    expect(takeover).toHaveLength(1);
    expect(takeover[0]).toMatch(/took over/i);
    const line = takeover[0]!.toLowerCase();
    for (const s of secretsOf(readState(statePath))) expect(line).not.toContain(s);
    expect(keyAddressesIn(line).size).toBe(0);
    expect(line).not.toContain('#startapp');
    expect(fs.existsSync(lockPath)).toBe(false);
  });

  it('plan 3.1 B item 9, lock: every write of the state file happens under the lock, and the lock is removed after it, also when the write throws (a failed rename, an unreadable state file)', async () => {
    const chain = track();
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    await vault.getStatus();
    const lockPath = `${statePath}.lock`;

    // Successful writes: the lock is there at each rename of the state file, and gone after the payout.
    const realRename = fs.renameSync.bind(fs);
    const lockAtRename: boolean[] = [];
    const watch = vi.spyOn(fs, 'renameSync').mockImplementation((src, dest) => {
      if (String(dest) === statePath) lockAtRename.push(fs.existsSync(lockPath));
      return realRename(src, dest);
    });
    await vault.payHuman({ amount: '1.00', recipientLabel: 'locked-writes' });
    watch.mockRestore();
    expect(lockAtRename.length).toBeGreaterThanOrEqual(2);
    expect(lockAtRename.every(Boolean)).toBe(true);
    expect(fs.existsSync(lockPath)).toBe(false);

    // A rename that throws: the payout stops before its send, and no lock is left behind.
    const failing = vi.spyOn(fs, 'renameSync').mockImplementation((src, dest) => {
      if (String(dest) === statePath) throw Object.assign(new Error('EPERM: operation not permitted, rename (mock)'), { code: 'EPERM' });
      return realRename(src, dest);
    });
    const sendsBefore = chain.mintSends();
    await expect(vault.payHuman({ amount: '1.00', recipientLabel: 'rename-fails' })).rejects.toMatchObject({ code: 'EPERM' });
    failing.mockRestore();
    expect(chain.mintSends()).toBe(sendsBefore);
    expect(fs.existsSync(lockPath)).toBe(false);

    // A state file that turned unreadable: refused, the file is left as it is, and no lock is left behind.
    fs.writeFileSync(statePath, '{ not json');
    await expect(vault.payHuman({ amount: '1.00', recipientLabel: 'unreadable' })).rejects.toMatchObject({
      code: 'STATE_FILE_UNREADABLE',
    });
    expect(readState(statePath)).toBe('{ not json');
    expect(fs.existsSync(lockPath)).toBe(false);
    expect(chain.mintSends()).toBe(sendsBefore);
  });

  it('review regression: stale-lock takeover never deletes or resurrects a fresh lock, and ensureOperatorKeyOnDisk runs under the lock', async () => {
    const chain = track();
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    await vault.getStatus();
    const lockPath = `${statePath}.lock`;

    // Hold a fresh takeover guard: takeOverStaleStateLock must refuse and leave a stale lock untouched.
    fs.writeFileSync(lockPath, 'stale-holder', { flag: 'wx' });
    const old = new Date(Date.now() - 60_000);
    fs.utimesSync(lockPath, old, old);
    const takeoverPath = `${lockPath}.takeover`;
    fs.writeFileSync(takeoverPath, 'other-taker', { flag: 'wx' });
    const tookWhileGuarded = (vault as unknown as { takeOverStaleStateLock(p: string): boolean }).takeOverStaleStateLock(lockPath);
    expect(tookWhileGuarded).toBe(false);
    expect(fs.readFileSync(lockPath, 'utf8')).toBe('stale-holder');
    fs.unlinkSync(takeoverPath);

    // If the lock is replaced with a fresh lock before unlink, takeOverStaleStateLock must not touch it.
    const realStat = fs.statSync.bind(fs);
    let statCalls = 0;
    const statSpy = vi.spyOn(fs, 'statSync').mockImplementation(((p: fs.PathLike, opts?: unknown) => {
      if (String(p) === lockPath) {
        statCalls++;
        if (statCalls === 2) {
          // Simulate Process 2 taking over stale-holder and acquiring fresh-holder right before re-check
          fs.writeFileSync(lockPath, 'fresh-holder');
        }
      }
      return realStat(p, opts as never);
    }) as typeof fs.statSync);
    const tookFresh = (vault as unknown as { takeOverStaleStateLock(p: string): boolean }).takeOverStaleStateLock(lockPath);
    statSpy.mockRestore();
    expect(tookFresh).toBe(false);
    expect(fs.readFileSync(lockPath, 'utf8')).toBe('fresh-holder');
    expect(fs.existsSync(takeoverPath)).toBe(false);
    fs.unlinkSync(lockPath);

    // ensureOperatorKeyOnDisk must acquire lockPath before creating the state file.
    const freshPath = tempStatePath();
    const freshLock = `${freshPath}.lock`;
    const freshVault = new PocketSlipVault({ stateFilePath: freshPath, isContainer: false });
    fs.mkdirSync(path.dirname(freshPath), { recursive: true });
    fs.writeFileSync(freshLock, 'busy-during-init', { flag: 'wx' });
    expect(() =>
      (freshVault as unknown as { ensureOperatorKeyOnDisk(): void }).ensureOperatorKeyOnDisk(),
    ).toThrow(/STATE_FILE_BUSY/);
    expect(fs.existsSync(freshPath)).toBe(false);
    fs.unlinkSync(freshLock);
  }, 45_000);

  it('review regression: settlePayoutIntent preserves notMinted indices on cancelled post-deadline retry and explicit-key replay', async () => {
    const chain = track();
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    await vault.getStatus();

    const batchId = 'batch-partial-replay';
    const key0 = '0x' + '11'.repeat(32);
    const key1 = '0x' + '22'.repeat(32);
    const intent = {
      key: 'explicit:partial-key-1',
      argsHash: 'fp-partial-1',
      explicit: true,
    };
    const v = vault as unknown as {
      pendingMints: Array<Record<string, unknown>>;
      settlePayoutIntent(
        tool: 'cryptoslip_pay_human' | 'cryptoslip_batch_payout',
        i: typeof intent,
      ): Promise<{ batchId: string; entries: unknown[]; notMinted: number[] } | null>;
    };
    v.pendingMints.push(
      {
        batchId,
        index: 0,
        tool: 'cryptoslip_batch_payout',
        intentKey: intent.key,
        argsHash: intent.argsHash,
        vault: 'v33',
        asset: 'USDC',
        mode: 'open',
        noTakeBack: true,
        amountUnits: '1000000',
        claimPrivateKey: key0,
        claimSigner: '0x1111111111111111111111111111111111111111',
        slipId: '501',
        validBefore: 1,
        recordedAt: new Date(Date.now() - 10_000).toISOString(),
        state: 'held',
      },
      {
        batchId,
        index: 1,
        tool: 'cryptoslip_batch_payout',
        intentKey: intent.key,
        argsHash: intent.argsHash,
        vault: 'v33',
        asset: 'USDC',
        mode: 'open',
        noTakeBack: true,
        amountUnits: '1000000',
        claimPrivateKey: key1,
        claimSigner: '0x2222222222222222222222222222222222222222',
        validBefore: 1,
        recordedAt: new Date(Date.now() - 10_000).toISOString(),
        state: 'held',
        notFoundAt: new Date().toISOString(),
      },
    );

    // Path (a): held index 0 + already-marked notFoundAt index 1 (e.g., retry after cancellation)
    const heldReplay = await v.settlePayoutIntent('cryptoslip_batch_payout', intent);
    expect(heldReplay?.notMinted).toEqual([1]);

    // Path (b): returned index 0 + already-marked notFoundAt index 1 (explicit-key replay within 24h)
    v.pendingMints[0]!.state = 'returned';
    v.pendingMints[0]!.returnedAt = new Date().toISOString();
    const returnedReplay = await v.settlePayoutIntent('cryptoslip_batch_payout', intent);
    expect(returnedReplay?.notMinted).toEqual([1]);
  });

  it('review regression: Windows STATUS_DELETE_PENDING transient EPERM retries <= 5 times and rethrows persistent EPERM', async () => {
    const chain = track();
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    await vault.getStatus();
    const lockPath = `${statePath}.lock`;

    const origWrite = fs.writeFileSync;
    let injectedFailures = 0;
    let maxInjected = 3;
    const spy = (file: fs.PathOrFileDescriptor, data: string | NodeJS.ArrayBufferView, options?: fs.WriteFileOptions) => {
      if (String(file) === lockPath && injectedFailures < maxInjected) {
        injectedFailures++;
        const err = Object.assign(new Error('EPERM: operation not permitted'), { code: 'EPERM' });
        throw err;
      }
      return origWrite(file, data, options);
    };

    try {
      (fs as unknown as { writeFileSync: typeof origWrite }).writeFileSync = spy as typeof origWrite;
      // (1) <= 5 transient EPERM failures while lockPath is absent: acquires lock, writes state, removes lock
      (vault as unknown as { syncStateToDisk(): void }).syncStateToDisk();
      expect(injectedFailures).toBe(3);
      expect(fs.existsSync(lockPath)).toBe(false);

      // (2) 6 consecutive EPERM failures while lockPath is absent: rethrows original EPERM, never STATE_FILE_BUSY
      injectedFailures = 0;
      maxInjected = 10;
      let caught: unknown = null;
      try {
        (vault as unknown as { syncStateToDisk(): void }).syncStateToDisk();
      } catch (e) {
        caught = e;
      }
      expect(caught).toMatchObject({ code: 'EPERM' });
      expect(injectedFailures).toBe(6);
    } finally {
      (fs as unknown as { writeFileSync: typeof origWrite }).writeFileSync = origWrite;
    }
  });
});
