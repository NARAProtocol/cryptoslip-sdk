// Routes of finding F-CLIENT-202 that belong to the MCP server (run sdk-mcp-2026-11-22, fix group 1, lane B), and the
// MCP half of F-CLIENT-201 route 14, F-CLIENT-215 route 23 and F-CLIENT-220 route 30.
// The sink: a payout slip is minted to a claim key that exists only in memory, and a failure, a crash or a lost
// answer after the send throws that key away. Each title starts with the record and the route of its table.
// The last tests check the acceptance points of plan 3.1 B: the crash points, the journal fields, an old state file,
// and the status output.
//
// The real executeBatchPayoutSlips runs against the payout model of Base in laneB-harness.ts. No network.
import fs from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import type { Hex } from 'viem';
import type { BatchPayoutToolInput } from '../../pocketSlip.js';
import {
  connect,
  createPayoutChain,
  gate,
  journalEntries,
  keyAddressesIn,
  payoutVault,
  pocketSlipRow,
  readState,
  removeTempDirs,
  secretsOf,
  slipsWithoutKey,
  tempStatePath,
  toolBody,
  urlFor,
  waitFor,
  watchJournalWrites,
  type ChainPoint,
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

/**
 * Makes the rename of the state file throw at write number `nth` (1-based, counted from now), and at every later
 * one unless `only` is set. Restoring touches only this spy (the harness's clock spy stays).
 */
function failStateWrites(
  statePath: string,
  nth: number,
  opts: { only?: boolean; onFail?: () => void } = {},
): { restore: () => void } {
  const realRename = fs.renameSync.bind(fs);
  let writes = 0;
  const spy = vi.spyOn(fs, 'renameSync').mockImplementation((src, dest) => {
    if (String(dest) === statePath) {
      writes += 1;
      if (opts.only ? writes === nth : writes >= nth) {
        opts.onFail?.();
        throw Object.assign(new Error('EPERM: operation not permitted, rename (mock)'), { code: 'EPERM' });
      }
    }
    return realRename(src, dest);
  });
  return { restore: () => spy.mockRestore() };
}

const linksText = (out: unknown): string => JSON.stringify(out ?? {});

// Two ETH slips from a plain wallet: one transaction each, so a step can fail between them.
const twoEthItems = (secondNoTakeBack: boolean): BatchPayoutToolInput => ({
  items: [
    { amount: '0.001', asset: 'ETH', noTakeBack: true },
    { amount: '0.002', asset: 'ETH', ...(secondNoTakeBack ? { noTakeBack: true } : {}) },
  ],
});

describe('F-CLIENT-202 routes (MCP): a payout never throws its keys away', () => {
  it('F-CLIENT-202 route 1: a mixed ERC-20 and ETH batch with no wallet client is refused before anything is sent, and nothing is held', async () => {
    const chain = track();
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath, paymaster: true });
    const { client, close } = await connect(vault);
    const res = await client.callTool({
      name: 'cryptoslip_batch_payout',
      arguments: { items: [{ amount: '0.50', noTakeBack: true }, { amount: '0.001', asset: 'ETH', noTakeBack: true }] },
    });
    expect(res.isError).toBe(true);
    const body = toolBody(res);
    expect(body.errorCode).toBe('BatchValidationError');
    expect(String(body.error)).toMatch(/Nothing was sent/);
    expect(chain.mintSends()).toBe(0);
    expect(chain.payoutSlips()).toEqual([]);
    expect(journalEntries(statePath)).toEqual([]);
    const status = toolBody(await client.callTool({ name: 'cryptoslip_status', arguments: {} }));
    expect((status.heldPayouts as { slips: number }).slips).toBe(0);
    await close();
  });

  it('F-CLIENT-202 route 3: pay_human from the pocket: the receipt wait fails after the bundler took the mint; the key is in the state file and the retry neither splits nor mints again', async () => {
    const pocketKey = generatePrivateKey();
    const row = { ...pocketSlipRow(4001n, pocketKey, 5_000_000n), nonce: 1n };
    const chain = track({ initialSlips: [row], receipt: () => 'reject' });
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath, paymaster: true, slipUrl: urlFor('4001', pocketKey) });
    const { client, close } = await connect(vault);
    const args = { amount: '0.50', noTakeBack: true, recipientLabel: 'pocket-receipt' };
    const first = toolBody(await client.callTool({ name: 'cryptoslip_pay_human', arguments: args }));
    expect(first.errorCode).toBe('PAYOUT_INCOMPLETE');
    expect(chain.broadcastedCalls).toHaveLength(1); // the funding split
    expect(chain.payoutSlips()).toHaveLength(1);
    expect(slipsWithoutKey(chain, readState(statePath))).toEqual([]);

    const body = toolBody(await client.callTool({ name: 'cryptoslip_pay_human', arguments: args }));
    expect(body.replayed).toBe(true);
    expect(typeof body.splitTxHash).toBe('string');
    expect(keyAddressesIn(String(body.outboundSlipUrl))).toContain(chain.payoutSlips()[0]!.claimSigner.toLowerCase());
    expect(chain.broadcastedCalls).toHaveLength(1);
    expect(chain.executorCalls()).toBe(1);
    await close();
  });

  it('F-CLIENT-202 route 9: pay_human and batch_payout called at once with NARA run one after the other: they never read the same NARA permit nonce, and both mint', async () => {
    const chain = track();
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    const [one, two] = await Promise.all([
      vault.payHuman({ amount: '2', asset: 'NARA', recipientLabel: 'nara-1' }),
      vault.batchPayout({ items: [{ amount: '3', asset: 'NARA', recipientRef: 'nara-2' }] }),
    ]);
    expect(one.slipId).toBeTruthy();
    expect(two.count).toBe(1);
    expect(chain.naraNonceReads).toEqual([0n, 1n]);
    expect(chain.payoutSlips()).toHaveLength(2);
  });

  it('F-CLIENT-202 route 12: a process that dies after the send leaves every key on disk, and a new process on the same file replays the batch without paying again', async () => {
    let snapshot = '';
    const statePath = tempStatePath();
    let receipts = 0;
    const chain = track({
      at: (p) => {
        if (p === 'after-receipt' && ++receipts === 2) {
          snapshot = readState(statePath);
          throw new Error('process killed (simulated)');
        }
      },
    });
    const walletKey = generatePrivateKey();
    const { vault } = payoutVault(chain, { stateFilePath: statePath, walletKey });
    const args = twoEthItems(false);
    await expect(vault.batchPayout(args)).rejects.toMatchObject({ code: 'PAYOUT_INCOMPLETE' });
    expect(chain.payoutSlips()).toHaveLength(2);
    expect(slipsWithoutKey(chain, snapshot)).toEqual([]);

    fs.writeFileSync(statePath, snapshot);
    const restarted = payoutVault(chain, { stateFilePath: statePath, walletKey }).vault;
    const beforeReplay = restarted.policy.getSnapshot();
    expect(beforeReplay.spendsInLastMinute).toBe(1);
    expect((await restarted.getStatus()).heldPayouts.slips).toBe(2);
    const body = await restarted.batchPayout(args);
    expect(body.replayed).toBe(true);
    expect(body.count).toBe(2);
    expect(slipsWithoutKey(chain, '', linksText(body.outboundLinks))).toEqual([]);
    expect(chain.executorCalls()).toBe(1);
    const afterReplay = restarted.policy.getSnapshot();
    expect(afterReplay.spendsInLastMinute).toBe(beforeReplay.spendsInLastMinute);
    expect(afterReplay.spentDailyUsdMicro).toBe(beforeReplay.spentDailyUsdMicro);
  });

  it('F-CLIENT-202 route 12: two servers on one state file, payouts interleaved in both orders: after every write the file holds the held entries of both, and neither ever writes a file that lacks an entry the other wrote', async () => {
    // Lane B2 (plan 3.1 B item 9). Mints 0 and 2 have their receipt wait fail, so each server leaves a held payout.
    for (const order of [['a', 'b', 'b', 'a'], ['b', 'a', 'a', 'b']] as const) {
      const chain = track({ receipt: (n) => (n % 2 === 0 ? 'reject' : 'ok') });
      const statePath = tempStatePath();
      const walletKey = generatePrivateKey();
      const a = payoutVault(chain, { stateFilePath: statePath, walletKey }).vault;
      await a.getStatus();
      // The second server starts on the file the first one made, before either has paid.
      const b = payoutVault(chain, { stateFilePath: statePath, walletKey }).vault;
      await b.getStatus();
      const watch = watchJournalWrites(statePath);
      const delivered: string[] = [];
      for (const [i, who] of order.entries()) {
        const out = await (who === 'a' ? a : b)
          .batchPayout({ items: [{ amount: `0.5${i}`, noTakeBack: true, recipientRef: `${who}-${i}` }, { amount: '0.40' }] })
          .catch(() => null);
        if (out) delivered.push(linksText(out));
        expect(slipsWithoutKey(chain, readState(statePath), delivered.join(' ')), `order ${order.join('')}, step ${i}`).toEqual([]);
      }
      watch.restore();
      expect(watch.writes()).toBeGreaterThanOrEqual(8);
      expect(watch.problems, `order ${order.join('')}`).toEqual([]);
      // Both held payouts are on disk, one from each server.
      const held = journalEntries(statePath).filter((e) => e.state === 'held' && typeof e.recipientRef === 'string');
      expect(new Set(held.map((e) => String(e.recipientRef).charAt(0)))).toEqual(new Set(['a', 'b']));
      expect(chain.executorCalls()).toBe(4);
      chain.restore();
    }
  });

  it('F-CLIENT-202 route 9: two servers (two processes) on one operator wallet and one state file pay NARA at the same time: whatever the shared nonce does to the later chunk, every slip has its key in the file or in an answer, and no write drops the other server\'s entries', async () => {
    // Lane B2 (plan 3.1 B item 9). Two processes do not share the payout lock, so both may read one NARA nonce
    // (F-CLIENT-243: two live servers on one pocket stay unsupported). What this route loses is the keys; they stay.
    const chain = track({ receipt: (n) => (n === 1 ? 'reject' : 'ok') });
    const statePath = tempStatePath();
    const walletKey = generatePrivateKey();
    const a = payoutVault(chain, { stateFilePath: statePath, walletKey }).vault;
    await a.getStatus();
    const b = payoutVault(chain, { stateFilePath: statePath, walletKey }).vault;
    await b.getStatus();
    const watch = watchJournalWrites(statePath);
    const outcomes = await Promise.allSettled([
      a.batchPayout({ items: [{ amount: '2', asset: 'NARA', recipientRef: 'nara-a' }] }),
      b.batchPayout({ items: [{ amount: '3', asset: 'NARA', recipientRef: 'nara-b' }] }),
    ]);
    watch.restore();
    expect(outcomes.filter((o) => o.status === 'rejected')).toHaveLength(1);
    expect(chain.payoutSlips()).toHaveLength(2);
    const delivered = outcomes.map((o) => (o.status === 'fulfilled' ? linksText(o.value) : '')).join(' ');
    expect(slipsWithoutKey(chain, readState(statePath), delivered)).toEqual([]);
    expect(watch.problems).toEqual([]);
    expect(journalEntries(statePath).filter((e) => e.state === 'held')).toHaveLength(1);
  });

  it('F-CLIENT-202 route 13: the client times out on a two-transaction batch; the server finishes it, keeps every key, and the retry returns both links', async () => {
    const g = gate();
    let receipts = 0;
    const chain = track({
      at: async (p) => {
        if (p === 'receipt' && ++receipts === 2) await g.wait;
      },
    });
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    const { client, close } = await connect(vault);
    const args = { items: [{ amount: '0.001', asset: 'ETH', noTakeBack: true }, { amount: '0.002', asset: 'ETH', noTakeBack: true }] };
    const first = await client
      .callTool({ name: 'cryptoslip_batch_payout', arguments: args }, undefined, { timeout: 150 })
      .then(
        () => 'answered',
        (err: Error) => err.message,
      );
    expect(first).toMatch(/timed out/i);
    for (let i = 0; i < 5; i++) await new Promise<void>((r) => setImmediate(r));
    g.release();
    await waitFor(() => journalEntries(statePath).filter((e) => typeof e.slipId === 'string').length === 2, 'the handler');
    expect(journalEntries(statePath).map((e) => e.state)).toEqual(['held', 'held']);
    expect(slipsWithoutKey(chain, readState(statePath))).toEqual([]);

    const body = toolBody(await client.callTool({ name: 'cryptoslip_batch_payout', arguments: args }));
    expect(body.replayed).toBe(true);
    expect(body.count).toBe(2);
    expect(slipsWithoutKey(chain, '', linksText(body.outboundLinks))).toEqual([]);
    expect(chain.executorCalls()).toBe(1);
    await close();
  });

  it('F-CLIENT-202 route 14: cryptoslip_reclaim_unclaimed finds a held revocable payout slip by its claim signer, though its id was never tracked, and takes it back', async () => {
    const chain = track({ receipt: (n) => (n === 1 ? 'reject' : 'ok') });
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    const { client, close } = await connect(vault);
    // A tracked revocable slip, so the reclaim scan is limited to tracked ids (the route's precondition).
    const tracked = toolBody(await client.callTool({ name: 'cryptoslip_pay_human', arguments: { amount: '0.50', recipientLabel: 'tracked' } }));
    expect(tracked.slipId).toBeTruthy();
    // A revocable payout whose receipt wait fails: minted, never tracked, held. And a held No take-back one.
    const failed = toolBody(
      await client.callTool({
        name: 'cryptoslip_batch_payout',
        arguments: { items: [{ amount: '0.75', recipientRef: 'held' }, { amount: '0.25', noTakeBack: true }] },
      }),
    );
    expect(failed.errorCode).toBe('PAYOUT_INCOMPLETE');
    const heldRow = chain.payoutSlips().find((r) => r.cancelLockedUntil === 0n && r.amount === 750_000n)!;
    expect((await vault.getStatus()).trackedRevocableSlipIds).toEqual([String(tracked.slipId)]);

    const scan = toolBody(await client.callTool({ name: 'cryptoslip_reclaim_unclaimed', arguments: { scanOnly: true } }));
    const ids = (scan.reclaimable as Array<{ slipId: string }>).map((r) => r.slipId);
    expect(ids).toContain(heldRow.slipId.toString());

    // Take back every reclaimable slip; the held one is among them.
    for (let i = 0; i < ids.length; i++) {
      const out = toolBody(await client.callTool({ name: 'cryptoslip_reclaim_unclaimed', arguments: {} }));
      expect(out.mode).toBe('reclaimed');
    }
    expect(chain.slips.get(heldRow.slipId.toString())!.status).toBe(3);
    // Its journal entry is gone; the No take-back slip stays held (it cannot be taken back).
    const left = journalEntries(statePath);
    expect(left).toHaveLength(1);
    expect(left[0]!.cancelLockedUntil).toBe('9999999999');
    expect(left[0]!.state).toBe('held');
    await close();
  });

  it('F-CLIENT-202 route 20: when the state write after the mint fails, pay_human and batch_payout still return the links with a warning, the keys stay in the file written before the send, and no copy of the file is left behind', async () => {
    for (const tool of ['cryptoslip_pay_human', 'cryptoslip_batch_payout'] as const) {
      const chain = track();
      const statePath = tempStatePath();
      const { vault } = payoutVault(chain, { stateFilePath: statePath });
      await vault.getStatus();
      // The first write (the journal before the send) works; every later one fails.
      const writes = failStateWrites(statePath, 2);
      const { client, close } = await connect(vault);
      const args =
        tool === 'cryptoslip_pay_human'
          ? { amount: '1.00', noTakeBack: true, recipientLabel: 'write-fails' }
          : { items: [{ amount: '0.50', noTakeBack: true }, { amount: '0.50' }] };
      const res = await client.callTool({ name: tool, arguments: args });
      expect(res.isError, tool).toBeFalsy();
      const body = toolBody(res);
      expect(String(body.warning)).toMatch(/state file could not be updated/);
      expect(slipsWithoutKey(chain, '', linksText(body))).toEqual([]);
      expect(slipsWithoutKey(chain, readState(statePath))).toEqual([]);
      expect(fs.readdirSync(path.dirname(statePath))).toEqual(['pocket-state.json']);
      // The file still says held, so the same call again replays; it does not pay again.
      const again = toolBody(await client.callTool({ name: tool, arguments: args }));
      expect(again.replayed, tool).toBe(true);
      expect(chain.executorCalls()).toBe(1);
      writes.restore();
      await close();
      // The next model of Base spies on the clock again: this one's spy goes first.
      chain.restore();
    }
  });

  it('F-CLIENT-202 route 21: when the receipt shows fewer slips than were prepared, batch_payout lists the unmatched slip from the prepared list and keeps its key, and the retry returns it', async () => {
    const chain = track({ receipt: () => 'drop-first-log' });
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    const { client, close } = await connect(vault);
    const args = { items: [{ amount: '0.50', noTakeBack: true, recipientRef: '@lost' }, { amount: '0.60', noTakeBack: true }] };
    const body = toolBody(await client.callTool({ name: 'cryptoslip_batch_payout', arguments: args }));
    expect(body.count).toBe(1);
    const unmatched = body.unmatched as Array<Record<string, unknown>>;
    expect(unmatched).toHaveLength(1);
    expect(unmatched[0]).toMatchObject({ index: 0, recipientRef: '@lost', noTakeBack: true });
    expect(String(unmatched[0]!.reason)).toMatch(/slip id not found in the receipt/);
    const lost = chain.payoutSlips().find((r) => r.amount === 500_000n)!;
    expect(String(unmatched[0]!.claimSigner).toLowerCase()).toBe(lost.claimSigner.toLowerCase());
    // Its key stays in the journal; the matched one is delivered and leaves it.
    const held = journalEntries(statePath);
    expect(held).toHaveLength(2);
    expect(held.find((e) => e.index === 0)!.state).toBe('held');
    expect(slipsWithoutKey(chain, readState(statePath), linksText(body))).toEqual([]);

    const retry = toolBody(await client.callTool({ name: 'cryptoslip_batch_payout', arguments: args }));
    expect(retry.replayed).toBe(true);
    expect(retry.count).toBe(2);
    expect(slipsWithoutKey(chain, '', linksText(retry.outboundLinks))).toEqual([]);
    expect(chain.executorCalls()).toBe(1);
    await close();
  });

  it('F-CLIENT-202 route 21: pay_human whose receipt holds no slip says so, keeps the key, and the retry returns the link', async () => {
    const chain = track({ receipt: () => 'drop-first-log' });
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    const { client, close } = await connect(vault);
    const args = { amount: '1.00', noTakeBack: true, recipientLabel: 'unmatched' };
    const first = toolBody(await client.callTool({ name: 'cryptoslip_pay_human', arguments: args }));
    expect(first.errorCode).toBe('PAYOUT_UNMATCHED');
    expect(slipsWithoutKey(chain, readState(statePath))).toEqual([]);
    const retry = toolBody(await client.callTool({ name: 'cryptoslip_pay_human', arguments: args }));
    expect(retry.replayed).toBe(true);
    expect(keyAddressesIn(String(retry.outboundSlipUrl))).toContain(chain.payoutSlips()[0]!.claimSigner.toLowerCase());
    expect(chain.executorCalls()).toBe(1);
    await close();
  });

  it('F-CLIENT-201 route 14: every key of a batch payout is in the state file before its transaction is sent, and the answer returns every link', async () => {
    const statePath = tempStatePath();
    let beforeSend = '';
    const chain = track({
      at: (p) => {
        if (p === 'before-accept' && !beforeSend) beforeSend = readState(statePath);
      },
    });
    const { vault } = payoutVault(chain, { stateFilePath: statePath, paymaster: true });
    const body = await vault.batchPayout({ items: [{ amount: '0.50', noTakeBack: true }, { amount: '0.50' }, { amount: '0.50', noTakeBack: true }] });
    const onDisk = (JSON.parse(beforeSend) as { pendingMints: Array<{ claimPrivateKey: Hex; claimSigner: string }> }).pendingMints;
    expect(onDisk).toHaveLength(3);
    for (const e of onDisk) expect(privateKeyToAccount(e.claimPrivateKey).address).toBe(e.claimSigner);
    expect(body.count).toBe(3);
    expect(slipsWithoutKey(chain, '', linksText(body.outboundLinks))).toEqual([]);
  });

  it('F-CLIENT-215 route 23: a pay_human send that throws after the node took the transaction (outcome unknown) keeps the key, and the retry replays the slip', async () => {
    const chain = track({ send: () => 'throw-after-accept' });
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    const args = { amount: '1.00', noTakeBack: true, recipientLabel: 'ambiguous-send' };
    await expect(vault.payHuman(args)).rejects.toMatchObject({ code: 'PAYOUT_INCOMPLETE' });
    expect(slipsWithoutKey(chain, readState(statePath))).toEqual([]);
    const body = await vault.payHuman(args);
    expect(body.replayed).toBe(true);
    expect(chain.executorCalls()).toBe(1);
  });

  it('F-CLIENT-220 route 30: a two-transaction batch whose second receipt wait fails keeps the keys of both transactions, and the retry returns both links', async () => {
    const chain = track({ receipt: (n) => (n === 1 ? 'reject' : 'ok') });
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    const args = twoEthItems(true);
    await expect(vault.batchPayout(args)).rejects.toMatchObject({ code: 'PAYOUT_INCOMPLETE' });
    expect(chain.payoutSlips()).toHaveLength(2);
    expect(slipsWithoutKey(chain, readState(statePath))).toEqual([]);
    const body = await vault.batchPayout(args);
    expect(body.replayed).toBe(true);
    expect(body.count).toBe(2);
    expect(slipsWithoutKey(chain, '', linksText(body.outboundLinks))).toEqual([]);
    expect(chain.executorCalls()).toBe(1);
  });
});

describe('F-CLIENT-202, plan 3.1 B acceptance: crash points, the journal, an old state file, the status output', () => {
  // Each step of a two-transaction payout where the process may die or the mock chain may stop. "write n" is the
  // n-th write of the state file during the payout (1: the journal before the send; 2: after the mint; 3: delivered).
  const crashPoints: Array<{ label: string; point?: ChainPoint; nth?: number; write?: number }> = [
    { label: 'before the hook (prepare)', point: 'prepare', nth: 1 },
    { label: 'after the hook', point: 'after-hook', nth: 1 },
    { label: 'at the first send, before the node takes it', point: 'before-accept', nth: 1 },
    { label: 'after the first send', point: 'after-accept', nth: 1 },
    { label: 'after the first receipt', point: 'after-receipt', nth: 1 },
    { label: 'at the second send, before the node takes it', point: 'before-accept', nth: 2 },
    { label: 'after the second send', point: 'after-accept', nth: 2 },
    { label: 'after the second receipt', point: 'after-receipt', nth: 2 },
    { label: 'during the state write before the send', write: 1 },
    { label: 'during the state write after the mint', write: 2 },
    { label: 'during the state write after the answer', write: 3 },
  ];

  for (const cp of crashPoints) {
    it(`F-CLIENT-202 route 12, crash point ${cp.label}: every slip on the mock chain has its key in the state file or in the caller's hands, then and after a restart`, async () => {
      const statePath = tempStatePath();
      let snapshot: string | null = null;
      let orphansAtDeath: string[] | null = null;
      const seen = new Map<string, number>();
      // `at` runs only during the payout, after `chain` is set.
      const chain: PayoutChain = track({
        at: (p) => {
          const n = (seen.get(p) ?? 0) + 1;
          seen.set(p, n);
          if (cp.point === p && cp.nth === n) {
            die();
            throw new Error('process killed (simulated)');
          }
        },
      });
      const die = (): void => {
        snapshot = readState(statePath);
        // At the moment of death, the caller holds nothing: only the file counts.
        orphansAtDeath = slipsWithoutKey(chain, snapshot);
      };
      const walletKey = generatePrivateKey();
      const { vault } = payoutVault(chain, { stateFilePath: statePath, walletKey });
      await vault.getStatus();
      const stopWrites =
        cp.write === undefined
          ? () => undefined
          : failStateWrites(statePath, cp.write, { only: true, onFail: die }).restore;
      const args = twoEthItems(false);
      const outcome = await vault.batchPayout(args).then(
        (out) => ({ out, err: null as unknown }),
        (err: unknown) => ({ out: null, err }),
      );
      stopWrites();
      expect(snapshot, 'the crash point was reached').not.toBeNull();
      expect(orphansAtDeath, 'slips without a key at the moment of death').toEqual([]);
      // The same process went on: what it returned or threw plus its file hold every key.
      const errText = outcome.err ? `${String(outcome.err)} ${JSON.stringify(outcome.err)}` : '';
      expect(slipsWithoutKey(chain, readState(statePath), `${linksText(outcome.out)} ${errText}`)).toEqual([]);
      expect(keyAddressesIn(errText).size).toBe(0);

      // A new process starts from the file as it was at the moment of death, long after every deadline.
      if (snapshot) fs.writeFileSync(statePath, snapshot);
      else fs.rmSync(statePath, { force: true });
      const restarted = payoutVault(chain, { stateFilePath: statePath, walletKey }).vault;
      chain.advance(2 * 60 * 60 * 1000);
      const deliveredBefore = outcome.out ? linksText(outcome.out) : '';
      const again = await restarted.batchPayout(args);
      expect(slipsWithoutKey(chain, readState(statePath), `${deliveredBefore} ${linksText(again)}`)).toEqual([]);
      // Never two slips for one item: each item index is on the chain at most once.
      expect(chain.payoutSlips().length).toBeLessThanOrEqual(2);
      const covered = new Set<number>([
        ...(again.outboundLinks ?? []).map((l) => l.index),
        ...(again.notMinted ?? []),
      ]);
      expect([...covered].sort()).toEqual([0, 1]);
    });
  }

  it('F-CLIENT-202 plan B item 1: one pendingMints entry per prepared slip is on disk before the first send, with every field the design names', async () => {
    const statePath = tempStatePath();
    let beforeSend = '';
    const chain = track({
      at: (p) => {
        if (p === 'before-accept' && !beforeSend) beforeSend = readState(statePath);
      },
    });
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    await vault.batchPayout({
      items: [
        { amount: '0.50', noTakeBack: true, recipientRef: '@one', note: 'n1' },
        { amount: '0.60', mode: 'code' },
        { amount: '0.0007', asset: 'cbBTC' },
      ],
    });
    const state = JSON.parse(beforeSend) as { version: number; pendingMints: Array<Record<string, unknown>> };
    expect(state.version).toBe(1);
    const entries = state.pendingMints;
    expect(entries).toHaveLength(3);
    expect(new Set(entries.map((e) => e.batchId)).size).toBe(1);
    for (const e of entries) {
      expect(e.tool).toBe('cryptoslip_batch_payout');
      expect(Number.isFinite(Date.parse(String(e.recordedAt)))).toBe(true);
      expect(e.vault).toBe('v33');
      expect(e.state).toBe('held');
      expect(String(e.intentKey)).toMatch(/^args:0x[0-9a-f]{64}$/);
      expect(String(e.validBefore)).toMatch(/^\d+$/);
      expect(String(e.claimSigner)).toMatch(/^0x[0-9a-fA-F]{40}$/);
      expect(e.creator).toBe(chain.payoutSlips()[0]!.creator);
    }
    const [a, b, c] = entries as [Record<string, unknown>, Record<string, unknown>, Record<string, unknown>];
    expect(a).toMatchObject({ index: 0, asset: 'USDC', amountUnits: '500000', mode: 'open', cancelLockedUntil: '9999999999', recipientRef: '@one', note: 'n1' });
    expect(privateKeyToAccount(a.claimPrivateKey as Hex).address).toBe(a.claimSigner);
    expect(b).toMatchObject({ index: 1, asset: 'USDC', amountUnits: '600000', mode: 'code', cancelLockedUntil: '0' });
    expect(typeof b.claimCode).toBe('string');
    expect(typeof b.codeSalt).toBe('string');
    expect(c).toMatchObject({ index: 2, asset: 'cbBTC', amountUnits: '70000', mode: 'open', cancelLockedUntil: '0' });
    // Delivered without an explicit key: returned, and kept for 24 hours (plan 3.1 B item 8; the old rule removed it).
    const delivered = (JSON.parse(readState(statePath)) as { pendingMints: Array<{ state: string }> }).pendingMints;
    expect(delivered.map((e) => e.state)).toEqual(['returned', 'returned', 'returned']);
  });

  it('F-CLIENT-202 plan B item 1: a state file written before the journal existed loads unchanged, keeps version 1, and a journal in an unknown shape stops the server without touching the file', async () => {
    const chain = track();
    const statePath = tempStatePath();
    const operatorPrivateKey = generatePrivateKey();
    const old = {
      version: 1,
      originalLineageHash: `0x${'00'.repeat(32)}`,
      activeSlipId: null,
      vault: 'v33',
      asset: 'USDC',
      operatorPrivateKey,
      operatorAddress: privateKeyToAccount(operatorPrivateKey).address,
      bootRotated: false,
      updatedAt: new Date().toISOString(),
      createdRevocableSlipIds: ['7'],
    };
    fs.writeFileSync(statePath, JSON.stringify(old));
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    const status = await vault.getStatus();
    expect(status.trackedRevocableSlipIds).toEqual(['7']);
    expect(status.heldPayouts).toMatchObject({ batches: 0, slips: 0, oldestRecordedAt: null });
    await vault.payHuman({ amount: '1.00' });
    const after = JSON.parse(readState(statePath)) as Record<string, unknown>;
    expect(after.version).toBe(1);
    expect(after.operatorPrivateKey).toBe(operatorPrivateKey);
    // The delivered payout is kept as returned for 24 hours (plan 3.1 B item 8; the old rule removed it at once).
    expect((after.pendingMints as Array<{ state: string }>).map((e) => e.state)).toEqual(['returned']);
    expect(after.createdRevocableSlipIds).toContain('7');

    const broken = JSON.stringify({ ...old, pendingMints: [{ tool: 'cryptoslip_pay_human' }] });
    fs.writeFileSync(statePath, broken);
    expect(() => payoutVault(chain, { stateFilePath: statePath })).toThrow(/STATE_FILE_UNREADABLE/);
    expect(readState(statePath)).toBe(broken);
  });

  it('F-CLIENT-202 plan B item 4: cryptoslip_status shows held batches (how many, how old, the total per asset) and holds no key, code, salt or link', async () => {
    const chain = track({ receipt: () => 'reject' });
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    const { client, close } = await connect(vault);
    const batch = toolBody(
      await client.callTool({
        name: 'cryptoslip_batch_payout',
        arguments: { items: [{ amount: '0.50', mode: 'code', noTakeBack: true }, { amount: '0.50' }] },
      }),
    );
    expect(batch.errorCode).toBe('PAYOUT_INCOMPLETE');
    const one = toolBody(await client.callTool({ name: 'cryptoslip_pay_human', arguments: { amount: '0.0001', asset: 'cbBTC' } }));
    expect(one.errorCode).toBe('PAYOUT_INCOMPLETE');
    chain.advance(90_000);
    const res = await client.callTool({ name: 'cryptoslip_status', arguments: {} });
    const held = toolBody(res).heldPayouts as Record<string, unknown>;
    expect(held).toMatchObject({ batches: 2, slips: 3, totalUnitsByAsset: { USDC: '1000000', cbBTC: '10000' } });
    expect(Number(held.oldestAgeSeconds)).toBeGreaterThanOrEqual(90);
    expect(Number.isFinite(Date.parse(String(held.oldestRecordedAt)))).toBe(true);
    const text = JSON.stringify(res).toLowerCase();
    const secrets = secretsOf(readState(statePath));
    expect(secrets.length).toBeGreaterThanOrEqual(3);
    for (const s of secrets) expect(text).not.toContain(s);
    expect(text).not.toContain('#startapp');
    expect(keyAddressesIn(text).size).toBe(0);
    await close();
  });
});
