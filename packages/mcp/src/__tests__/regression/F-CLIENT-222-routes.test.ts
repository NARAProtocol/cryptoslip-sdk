// Routes of finding F-CLIENT-222 (run sdk-mcp-2026-11-22, fix group 1, lane B).
// The sink: a payout mint reaches the chain after the MCP request that asked for it was cancelled or its connection
// closed, so the new slips' keys exist only in an answer the MCP SDK throws away, and the model, which saw only an
// error, pays again. One test per open route of the record's "Alternative paths" table; each title starts with it.
//
// The real executeBatchPayoutSlips runs against the payout model of Base in laneB-harness.ts. No network.
import fs from 'node:fs';
import { afterEach, describe, expect, it } from 'vitest';
import { privateKeyToAccount, generatePrivateKey } from 'viem/accounts';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { createCryptoSlipMcpServer } from '../../server.js';
import {
  connect,
  createPayoutChain,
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
  for (const c of chains.splice(0)) c.restore();
  removeTempDirs();
});

function gate(): { wait: Promise<void>; release: () => void } {
  let release!: () => void;
  const wait = new Promise<void>((r) => (release = r));
  return { wait, release };
}

async function waitFor(cond: () => boolean, what: string): Promise<void> {
  for (let i = 0; i < 2000; i++) {
    if (cond()) return;
    await new Promise((r) => setTimeout(r, 2));
  }
  throw new Error(`timed out waiting for ${what}`);
}

/** A chain that holds the first mint at `point` until the test releases it. */
function heldChain(point: 'receipt' | 'after-accept' | 'direct' = 'receipt', extra: PayoutChainOptions = {}) {
  const g = gate();
  let holding = true;
  const chain = track({
    ...extra,
    at: async (p) => {
      if (p === point && holding) {
        holding = false;
        await g.wait;
      }
    },
  });
  return { chain, release: g.release, reached: () => chain.events.includes(point) };
}

const heldEntries = (statePath: string): Array<Record<string, unknown>> => {
  const text = readState(statePath);
  return text ? ((JSON.parse(text) as { pendingMints?: Array<Record<string, unknown>> }).pendingMints ?? []) : [];
};

/** Calls a tool and cancels the request once `reached()` is true; resolves when the server's handler is done. */
async function cancelledCall(
  client: Awaited<ReturnType<typeof connect>>['client'],
  name: string,
  args: Record<string, unknown>,
  reached: () => boolean,
  release: () => void,
  statePath: string | null,
  settled: () => boolean,
): Promise<string> {
  const ctrl = new AbortController();
  const first = client
    .callTool({ name, arguments: args }, undefined, { signal: ctrl.signal })
    .then(
      () => 'answered',
      (err: Error) => `client error: ${err.message}`,
    );
  await waitFor(reached, 'the mint to reach the held point');
  ctrl.abort('Request timed out');
  const outcome = await first;
  // Let notifications/cancelled reach the server before the mint goes on.
  for (let i = 0; i < 5; i++) await new Promise<void>((r) => setImmediate(r));
  release();
  await waitFor(settled, `the cancelled handler to finish (${statePath ?? 'no state file'})`);
  return outcome;
}

describe('F-CLIENT-222 routes: a cancelled payout keeps its keys, and a retry delivers the first payout', () => {
  it('F-CLIENT-222 route 1: a cancelled cryptoslip_pay_human from a wallet keeps its key in the state file, and the retry returns the same link without paying again', async () => {
    const { chain, release, reached } = heldChain('receipt');
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    const { client, close } = await connect(vault);
    const args = { amount: '1.00', noTakeBack: true, recipientLabel: 'bounty-1' };

    const outcome = await cancelledCall(client, 'cryptoslip_pay_human', args, reached, release, statePath, () =>
      heldEntries(statePath).some((e) => typeof e.slipId === 'string'),
    );
    expect(outcome).toMatch(/^client error/);
    expect(chain.payoutSlips()).toHaveLength(1);
    expect(heldEntries(statePath).map((e) => e.state)).toEqual(['held']);
    expect(slipsWithoutKey(chain, readState(statePath))).toEqual([]);

    const retry = await client.callTool({ name: 'cryptoslip_pay_human', arguments: args });
    const body = toolBody(retry);
    expect(retry.isError).toBeFalsy();
    expect(body.replayed).toBe(true);
    expect(chain.executorCalls()).toBe(1);
    expect(chain.payoutSlips()).toHaveLength(1);
    expect(keyAddressesIn(String(body.outboundSlipUrl))).toContain(chain.payoutSlips()[0]!.claimSigner.toLowerCase());
    expect(vault.policy.getSnapshot().spendsInLastMinute).toBe(1);
    // Delivered without an explicit key: returned, and kept for 24 hours (plan 3.1 B item 8; the old rule removed it).
    expect(heldEntries(statePath).map((e) => e.state)).toEqual(['returned']);
    await close();
  });

  it('F-CLIENT-222 route 2: a cancelled cryptoslip_batch_payout of No take-back and revocable items keeps every key, and the retry returns all its links once', async () => {
    const { chain, release, reached } = heldChain('receipt');
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    const { client, close } = await connect(vault);
    const args = {
      items: [
        { amount: '0.50', noTakeBack: true, recipientRef: '@a' },
        { amount: '0.50', noTakeBack: true, recipientRef: '@b' },
        { amount: '0.50', recipientRef: '@c' },
      ],
      format: 'both',
    };
    await cancelledCall(client, 'cryptoslip_batch_payout', args, reached, release, statePath, () =>
      heldEntries(statePath).filter((e) => typeof e.slipId === 'string').length === 3,
    );
    expect(chain.payoutSlips()).toHaveLength(3);
    expect(slipsWithoutKey(chain, readState(statePath))).toEqual([]);

    const retry = toolBody(await client.callTool({ name: 'cryptoslip_batch_payout', arguments: args }));
    expect(retry.replayed).toBe(true);
    expect(retry.count).toBe(3);
    const links = (retry.outboundLinks as Array<{ url: string }>).map((l) => l.url).join('\n');
    expect(slipsWithoutKey(chain, '', links)).toEqual([]);
    expect(String(retry.outboundCsv)).toContain((retry.outboundLinks as Array<{ url: string }>)[2]!.url);
    expect(chain.executorCalls()).toBe(1);
    expect(vault.policy.getSnapshot().spendsInLastMinute).toBe(1);
    // The revocable slip is tracked for reclaim.
    expect((await vault.getStatus()).trackedRevocableSlipIds).toHaveLength(1);
    await close();
  });

  it('F-CLIENT-222 route 3: when the client connection closes during the mint, the slips stay held and a new connection gets their links', async () => {
    const { chain, release, reached } = heldChain('receipt');
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    const first = await connect(vault);
    const args = { amount: '0.75', noTakeBack: true, recipientLabel: 'closed' };
    const pending = first.client.callTool({ name: 'cryptoslip_pay_human', arguments: args }).then(
      () => 'answered',
      (err: Error) => err.message,
    );
    await waitFor(reached, 'the mint');
    await first.client.close();
    expect(await pending).toMatch(/closed/i);
    release();
    await waitFor(() => heldEntries(statePath).some((e) => typeof e.slipId === 'string'), 'the handler');
    expect(heldEntries(statePath)[0]!.state).toBe('held');

    const second = await connect(vault);
    const body = toolBody(await second.client.callTool({ name: 'cryptoslip_pay_human', arguments: args }));
    expect(body.replayed).toBe(true);
    expect(chain.executorCalls()).toBe(1);
    await first.close();
    await second.close();
  });

  it('F-CLIENT-222 route 4: a cancel during the funding split of a pocket does not stop the mint, its key is journaled, and the retry neither splits nor mints again', async () => {
    const pocketKey = generatePrivateKey();
    // Already kept to the key in its link (nonce 1), so no boot keep runs.
    const row = { ...pocketSlipRow(4001n, pocketKey, 5_000_000n), nonce: 1n };
    const { chain, release, reached } = heldChain('direct', { initialSlips: [row] });
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath, paymaster: true, slipUrl: urlFor('4001', pocketKey) });
    const { client, close } = await connect(vault);
    const args = { amount: '0.50', noTakeBack: true, recipientLabel: 'pocket' };
    await cancelledCall(client, 'cryptoslip_pay_human', args, reached, release, statePath, () =>
      heldEntries(statePath).some((e) => typeof e.slipId === 'string'),
    );
    expect(chain.broadcastedCalls).toHaveLength(1); // the split
    expect(chain.payoutSlips()).toHaveLength(1);
    expect(slipsWithoutKey(chain, readState(statePath))).toEqual([]);

    const body = toolBody(await client.callTool({ name: 'cryptoslip_pay_human', arguments: args }));
    expect(body.replayed).toBe(true);
    expect(typeof body.splitTxHash).toBe('string');
    expect(chain.broadcastedCalls).toHaveLength(1);
    expect(chain.executorCalls()).toBe(1);
    await close();
  });

  it('F-CLIENT-222 route 6: through the paymaster, a UserOperation still pending after the poll keeps its key, and the retry finds the slip on Base by its claim signer', async () => {
    const chain = track({ userOp: () => 'pending' });
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath, paymaster: true });
    const { client, close } = await connect(vault);
    const args = { amount: '1.00', noTakeBack: true, recipientLabel: 'paymaster' };
    const first = await client.callTool({ name: 'cryptoslip_pay_human', arguments: args });
    expect(first.isError).toBe(true);
    expect(toolBody(first).errorCode).toBe('PAYOUT_INCOMPLETE');
    // The keys were on disk before the operation was submitted.
    expect(chain.events.indexOf('after-hook')).toBeLessThan(chain.events.indexOf('before-accept'));
    expect(slipsWithoutKey(chain, readState(statePath))).toEqual([]);
    expect(heldEntries(statePath)[0]!.slipId).toBeUndefined();

    const body = toolBody(await client.callTool({ name: 'cryptoslip_pay_human', arguments: args }));
    expect(body.replayed).toBe(true);
    expect(body.slipId).toBe(chain.payoutSlips()[0]!.slipId.toString());
    // The pending operation's transaction hash was never known here, so the replay has none.
    expect(body.txHash).toBeUndefined();
    expect(chain.executorCalls()).toBe(1);
    await close();
  }, 20_000);

  it('F-CLIENT-222 route 7: on the direct path a receipt wait that fails after the send keeps the key, and the retry replays the slip', async () => {
    const chain = track({ receipt: () => 'reject' });
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    const { client, close } = await connect(vault);
    const args = { amount: '1.00', noTakeBack: true };
    const first = toolBody(await client.callTool({ name: 'cryptoslip_pay_human', arguments: args }));
    expect(first.errorCode).toBe('PAYOUT_INCOMPLETE');
    expect(slipsWithoutKey(chain, readState(statePath))).toEqual([]);
    const body = toolBody(await client.callTool({ name: 'cryptoslip_pay_human', arguments: args }));
    expect(body.replayed).toBe(true);
    expect(chain.executorCalls()).toBe(1);
    expect(vault.policy.getSnapshot().spendsInLastMinute).toBe(1);
    await close();
  });

  it('F-CLIENT-222 route 8: a batch of several transactions that fails before its second send keeps both keys; the retry waits for the deadline, then returns the landed slip and names the other as not minted', async () => {
    const chain = track({ send: (n) => (n === 1 ? 'throw-before-accept' : 'ok') });
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    const { client, close } = await connect(vault);
    // Two ETH items from a plain wallet: one transaction per slip.
    const args = { items: [{ amount: '0.001', asset: 'ETH', noTakeBack: true }, { amount: '0.002', asset: 'ETH', noTakeBack: true }] };
    const first = toolBody(await client.callTool({ name: 'cryptoslip_batch_payout', arguments: args }));
    expect(first.errorCode).toBe('PAYOUT_INCOMPLETE');
    expect(chain.payoutSlips()).toHaveLength(1);
    expect(heldEntries(statePath)).toHaveLength(2);
    expect(slipsWithoutKey(chain, readState(statePath))).toEqual([]);

    const pending = toolBody(await client.callTool({ name: 'cryptoslip_batch_payout', arguments: args }));
    expect(pending.errorCode).toBe('PAYOUT_PENDING');
    const retryAfter = /Call again after (\S+Z):/.exec(String(pending.error))?.[1];
    expect(Number.isFinite(Date.parse(String(retryAfter)))).toBe(true);
    // The time to call again is after the signed authorisation's deadline (one hour by default).
    expect(Date.parse(String(retryAfter))).toBeGreaterThan(Date.now() + 59 * 60 * 1000);
    expect(chain.executorCalls()).toBe(1);

    chain.advance(2 * 60 * 60 * 1000);
    const body = toolBody(await client.callTool({ name: 'cryptoslip_batch_payout', arguments: args }));
    expect(body.replayed).toBe(true);
    expect(body.count).toBe(1);
    expect(body.notMinted).toEqual([1]);
    expect(chain.executorCalls()).toBe(1);
    // The landed slip is returned; the other keeps its key, marked as not found, for 30 days (plan 3.1 B items 7
    // and 8; the old rule deleted both).
    expect(heldEntries(statePath).map((e) => [e.index, e.state, typeof e.notFoundAt])).toEqual([
      [0, 'returned', 'undefined'],
      [1, 'held', 'string'],
    ]);
    await close();
  });

  it('F-CLIENT-222 route 9: a client that asks for progress gets progress notifications during the payout, and none holds a key or a link', async () => {
    const chain = track();
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    const { client, close } = await connect(vault);
    const messages: string[] = [];
    const res = await client.callTool(
      { name: 'cryptoslip_batch_payout', arguments: { items: [{ amount: '0.50', mode: 'code' }, { amount: '0.50' }] } },
      undefined,
      { onprogress: (p) => messages.push(JSON.stringify(p)), resetTimeoutOnProgress: true, timeout: 10_000 },
    );
    expect(res.isError).toBeFalsy();
    expect(messages.length).toBeGreaterThanOrEqual(2);
    const text = messages.join('\n').toLowerCase();
    expect(text).not.toContain('#startapp');
    const body = toolBody(res);
    for (const link of body.outboundLinks as Array<{ url: string; claimCode?: string }>) {
      expect(keyAddressesIn(text).size).toBe(0);
      if (link.claimCode) expect(text).not.toContain(link.claimCode.toLowerCase());
    }
    await close();
  });

  it('F-CLIENT-222 route 10: the retry is recognised by its normalised arguments (amount written another way, keys in another order) and pays nothing new', async () => {
    const { chain, release, reached } = heldChain('receipt');
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    const { client, close } = await connect(vault);
    await cancelledCall(
      client,
      'cryptoslip_pay_human',
      { amount: '1.5', asset: 'USDC', noTakeBack: true, note: 'thanks' },
      reached,
      release,
      statePath,
      () => heldEntries(statePath).some((e) => typeof e.slipId === 'string'),
    );
    const body = toolBody(
      await client.callTool({
        name: 'cryptoslip_pay_human',
        arguments: { note: 'thanks', noTakeBack: true, amount: '1500000', amountIsAtomic: true },
      }),
    );
    expect(body.replayed).toBe(true);
    expect(chain.executorCalls()).toBe(1);
    // A different note is a different payout.
    const other = toolBody(
      await client.callTool({ name: 'cryptoslip_pay_human', arguments: { amount: '1.5', noTakeBack: true, note: 'other' } }),
    );
    expect(other.replayed).toBeUndefined();
    expect(chain.executorCalls()).toBe(2);
    await close();
  });

  it('F-CLIENT-222 route 11: an explicit idempotencyKey is answered from the payout journal, not from the policy dedup window: two minutes later it still pays nothing', async () => {
    const chain = track();
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    const { client, close } = await connect(vault);
    const args = { amount: '1.00', noTakeBack: true, idempotencyKey: 'job-11:payout' };
    const first = toolBody(await client.callTool({ name: 'cryptoslip_pay_human', arguments: args }));
    expect(first.replayed).toBeUndefined();
    chain.advance(2 * 60 * 1000);
    const second = toolBody(await client.callTool({ name: 'cryptoslip_pay_human', arguments: args }));
    expect(second.replayed).toBe(true);
    expect(second.outboundSlipUrl).toBe(first.outboundSlipUrl);
    expect(chain.executorCalls()).toBe(1);
    expect(vault.policy.getSnapshot().spentDailyUsdMicro).toBe('1000000');
    await close();
  });

  it('F-CLIENT-222 route 12: a retry that arrives while the cancelled call is still minting waits for it, then replays it', async () => {
    const { chain, release, reached } = heldChain('receipt');
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    const { client, close } = await connect(vault);
    const args = { amount: '1.00', noTakeBack: true, recipientLabel: 'overlap' };
    const ctrl = new AbortController();
    const first = client
      .callTool({ name: 'cryptoslip_pay_human', arguments: args }, undefined, { signal: ctrl.signal })
      .catch(() => 'cancelled');
    await waitFor(reached, 'the first mint');
    ctrl.abort('Request timed out');
    await first;
    const retry = client.callTool({ name: 'cryptoslip_pay_human', arguments: args });
    for (let i = 0; i < 20; i++) await new Promise<void>((r) => setImmediate(r));
    expect(chain.executorCalls()).toBe(1);
    release();
    const body = toolBody(await retry);
    expect(body.replayed).toBe(true);
    expect(chain.executorCalls()).toBe(1);
    expect(chain.payoutSlips()).toHaveLength(1);
    await close();
  });

  it('F-CLIENT-222 route 16: without a state file, the server refuses a No take-back payout before anything is sent; a revocable one is replayed from memory after a cancel', async () => {
    const { chain, release, reached } = heldChain('receipt');
    const { vault } = payoutVault(chain, { stateFilePath: null, operatorPrivateKey: generatePrivateKey() });
    const { client, close } = await connect(vault);
    for (const call of [
      { name: 'cryptoslip_pay_human', arguments: { amount: '1.00', noTakeBack: true } },
      { name: 'cryptoslip_batch_payout', arguments: { items: [{ amount: '1.00' }, { amount: '1.00', noTakeBack: true }] } },
    ]) {
      const body = toolBody(await client.callTool(call));
      expect(body.errorCode, call.name).toBe('KEY_PERSISTENCE_REQUIRED');
    }
    expect(chain.executorCalls()).toBe(0);
    expect(vault.policy.getSnapshot().spendsInLastMinute).toBe(0);

    const args = { amount: '1.00', recipientLabel: 'revocable' };
    const ctrl = new AbortController();
    const first = client
      .callTool({ name: 'cryptoslip_pay_human', arguments: args }, undefined, { signal: ctrl.signal })
      .catch(() => 'cancelled');
    await waitFor(reached, 'the mint');
    ctrl.abort('Request timed out');
    await first;
    release();
    await waitFor(() => chain.payoutSlips().length === 1, 'the mint');
    for (let i = 0; i < 50; i++) await new Promise<void>((r) => setImmediate(r));
    expect((await vault.getStatus()).heldPayouts.slips).toBe(1);
    const body = toolBody(await client.callTool({ name: 'cryptoslip_pay_human', arguments: args }));
    expect(body.replayed).toBe(true);
    expect(chain.executorCalls()).toBe(1);
    await close();
  });

  it('F-CLIENT-222 route 17: after the process dies during the mint, a new process on the same state file settles the payout from the chain and replays it', async () => {
    let snapshot = '';
    const statePath = tempStatePath();
    const chain = track({
      at: (p) => {
        if (p === 'after-accept') {
          // The process dies here: this is all that is on disk.
          snapshot = readState(statePath);
          throw new Error('process killed (simulated)');
        }
      },
    });
    const walletKey = generatePrivateKey();
    const { vault } = payoutVault(chain, { stateFilePath: statePath, walletKey });
    const args = { amount: '1.00', noTakeBack: true, recipientLabel: 'restart' };
    await vault.payHuman(args).catch(() => undefined);
    expect(chain.payoutSlips()).toHaveLength(1);
    expect(slipsWithoutKey(chain, snapshot)).toEqual([]);

    // A new process starts from the file as it was when the old one died.
    fs.writeFileSync(statePath, snapshot);
    const restarted = payoutVault(chain, { stateFilePath: statePath, walletKey }).vault;
    const beforeReplay = restarted.policy.getSnapshot();
    expect(beforeReplay.spendsInLastMinute).toBe(1);
    expect((await restarted.getStatus()).heldPayouts.slips).toBe(1);
    const body = await restarted.payHuman(args);
    expect(body.replayed).toBe(true);
    expect(body.txHash).toBeUndefined();
    expect(keyAddressesIn(body.outboundSlipUrl)).toContain(chain.payoutSlips()[0]!.claimSigner.toLowerCase());
    expect(chain.executorCalls()).toBe(1);
    const afterReplay = restarted.policy.getSnapshot();
    expect(afterReplay.spendsInLastMinute).toBe(beforeReplay.spendsInLastMinute);
    expect(afterReplay.spentDailyUsdMicro).toBe(beforeReplay.spentDailyUsdMicro);
  });

  it('F-CLIENT-222 route 17: a second process on the same state file: a payout of one server that failed after its send keeps its key in the file while the other server pays and writes, and a restart replays it without paying again', async () => {
    // Lane B2 (plan 3.1 B item 9): every write merges the journal of the file, so the other server cannot drop it.
    const chain = track({ receipt: (n) => (n === 0 ? 'reject' : 'ok') });
    const statePath = tempStatePath();
    const walletKey = generatePrivateKey();
    const a = payoutVault(chain, { stateFilePath: statePath, walletKey }).vault;
    await a.getStatus();
    // The second process starts on the same file before the first one pays.
    const b = payoutVault(chain, { stateFilePath: statePath, walletKey }).vault;
    await b.getStatus();
    const args = { amount: '1.00', noTakeBack: true, recipientLabel: 'two-processes' };
    await expect(a.payHuman(args)).rejects.toMatchObject({ code: 'PAYOUT_INCOMPLETE' });
    expect(slipsWithoutKey(chain, readState(statePath))).toEqual([]);

    const other = await b.payHuman({ amount: '2.00', noTakeBack: true, recipientLabel: 'other' });
    expect(slipsWithoutKey(chain, readState(statePath), other.outboundSlipUrl)).toEqual([]);
    expect(heldEntries(statePath).filter((e) => e.state === 'held')).toHaveLength(1);

    // The first server dies; a new process on the same file settles its payout from the chain and replays it.
    const restarted = payoutVault(chain, { stateFilePath: statePath, walletKey }).vault;
    expect((await restarted.getStatus()).heldPayouts.slips).toBe(1);
    const body = await restarted.payHuman(args);
    expect(body.replayed).toBe(true);
    expect(chain.executorCalls()).toBe(2);
    expect(chain.payoutSlips()).toHaveLength(2);
  });

  it('F-CLIENT-222 route 18: when a third party lands the same open permits first and the own transaction reverts, the keys are kept and the retry replays the slips it landed', async () => {
    const chain = track({ send: () => 'frontrun' });
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    const args = { items: [{ amount: '0.50', noTakeBack: true }, { amount: '0.50' }] };
    await expect(vault.batchPayout(args)).rejects.toMatchObject({ code: 'PAYOUT_INCOMPLETE' });
    expect(slipsWithoutKey(chain, readState(statePath))).toEqual([]);
    const body = await vault.batchPayout(args);
    expect(body.replayed).toBe(true);
    expect(body.count).toBe(2);
    expect(chain.executorCalls()).toBe(1);
  });

  for (const [asset, amount, vaultTag] of [
    ['USDC', '1.00', 'v33'],
    ['cbBTC', '0.0001', 'v33'],
    ['NARA', '2', 'v33'],
    ['ETH', '0.001', 'v33'],
    ['USDC', '1.00', 'v32'],
  ] as const) {
    it(`F-CLIENT-222 route 20: ${asset} on ${vaultTag}: a cancelled payout keeps its key and the retry replays it`, async () => {
      const { chain, release, reached } = heldChain('receipt');
      const statePath = tempStatePath();
      const walletKey = generatePrivateKey();
      if (vaultTag === 'v32') {
        // A pocket whose state says it works on v32.
        const operatorPrivateKey = generatePrivateKey();
        fs.writeFileSync(
          statePath,
          JSON.stringify({
            version: 1,
            originalLineageHash: `0x${'00'.repeat(32)}`,
            activeSlipId: null,
            vault: 'v32',
            asset: 'USDC',
            operatorPrivateKey,
            operatorAddress: privateKeyToAccount(operatorPrivateKey).address,
            bootRotated: false,
            updatedAt: new Date().toISOString(),
            createdRevocableSlipIds: [],
          }),
        );
      }
      const { vault } = payoutVault(chain, { stateFilePath: statePath, walletKey });
      const { client, close } = await connect(vault);
      const args = { amount, asset, noTakeBack: true };
      await cancelledCall(client, 'cryptoslip_pay_human', args, reached, release, statePath, () =>
        heldEntries(statePath).some((e) => typeof e.slipId === 'string'),
      );
      const entry = heldEntries(statePath)[0]!;
      expect(entry.vault).toBe(vaultTag);
      expect(entry.asset).toBe(asset);
      expect(slipsWithoutKey(chain, readState(statePath))).toEqual([]);
      const body = toolBody(await client.callTool({ name: 'cryptoslip_pay_human', arguments: args }));
      expect(body.replayed).toBe(true);
      expect(body.vault).toBe(vaultTag);
      expect(chain.executorCalls()).toBe(1);
      await close();
    });
  }

  it('F-CLIENT-222 route 1 and 2, the answers: no tool answer or error of these paths holds a key, a code or a salt outside the links it returns', async () => {
    const chain = track({ receipt: (n) => (n === 0 ? 'reject' : 'ok') });
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    const { client, close } = await connect(vault);
    const args = { items: [{ amount: '0.50', mode: 'code', noTakeBack: true }, { amount: '0.50' }] };
    const failed = await client.callTool({ name: 'cryptoslip_batch_payout', arguments: args });
    const secrets = secretsOf(readState(statePath));
    expect(secrets.length).toBeGreaterThanOrEqual(3);
    const failedText = JSON.stringify(failed).toLowerCase();
    for (const s of secrets) expect(failedText).not.toContain(s);
    const status = JSON.stringify(await client.callTool({ name: 'cryptoslip_status', arguments: {} })).toLowerCase();
    for (const s of secrets) expect(status).not.toContain(s);
    expect(status).not.toContain('#startapp');
    await close();
  });
});

// Plan 3.1 B item 6, decided 23 Nov 2026: one test per bullet.
describe('F-CLIENT-222 item 6: a retry after a lost answer delivers the first payout and does not pay again', () => {
  it('F-CLIENT-222 item 6, intent key: an idempotencyKey outside 1 to 64 letters, digits, ".", "_", ":" and "-" is refused before anything is sent; a key reused with other arguments is refused; without a key the intent is the hash of the normalised arguments', async () => {
    const chain = track({ receipt: (n) => (n === 1 ? 'reject' : 'ok') });
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    const { client, close } = await connect(vault);
    for (const bad of ['', 'has space', 'x'.repeat(65), 'semi;colon', 'slash/no', 'ümlaut']) {
      const res = await client.callTool({ name: 'cryptoslip_pay_human', arguments: { amount: '1.00', idempotencyKey: bad } });
      expect(res.isError, JSON.stringify(bad)).toBe(true);
    }
    const tooLong = 'y'.repeat(65);
    const libraryError = await vault.payHuman({ amount: '1.00', idempotencyKey: tooLong }).catch((err: Error) => err);
    expect(libraryError).toMatchObject({ code: 'INVALID_IDEMPOTENCY_KEY' });
    expect(String((libraryError as Error).message)).not.toContain(tooLong);
    expect(chain.executorCalls()).toBe(0);
    expect(vault.policy.getSnapshot().spendsInLastMinute).toBe(0);

    const key = `A-z_0.9:${'k'.repeat(56)}`; // 64 characters
    const first = toolBody(await client.callTool({ name: 'cryptoslip_pay_human', arguments: { amount: '1.00', idempotencyKey: key } }));
    expect(first.slipId).toBeTruthy();
    expect(heldEntries(statePath)[0]!.intentKey).toBe(`key:${key}`);
    const reused = toolBody(await client.callTool({ name: 'cryptoslip_pay_human', arguments: { amount: '2.00', idempotencyKey: key } }));
    expect(reused.errorCode).toBe('IDEMPOTENCY_KEY_REUSED');
    expect(chain.executorCalls()).toBe(1);

    // Without a key (a held batch, so its entry stays to be read): the hash of the tool and its normalised arguments.
    const held = toolBody(await client.callTool({ name: 'cryptoslip_pay_human', arguments: { amount: '1.25', note: 'n' } }));
    expect(held.errorCode).toBe('PAYOUT_INCOMPLETE');
    const entry = heldEntries(statePath).find((e) => e.state === 'held')!;
    expect(String(entry.intentKey)).toMatch(/^args:0x[0-9a-f]{64}$/);
    expect(entry.intentKey).toBe(`args:${String(entry.argsHash)}`);
    expect(entry.explicitIntentKey).toBe(false);
    await close();
  });

  it('F-CLIENT-222 item 6, held batch: a call with the intent key of a held batch mints nothing, returns the first payout\'s links with replayed true, and records no new spend', async () => {
    const chain = track({ receipt: () => 'reject' });
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    const { client, close } = await connect(vault);
    // Open links only: the test reads a slip's key back from its link (a code link holds no key).
    const args = { items: [{ amount: '0.50', noTakeBack: true }, { amount: '0.50' }], idempotencyKey: 'run-7:held' };
    const first = toolBody(await client.callTool({ name: 'cryptoslip_batch_payout', arguments: args }));
    expect(first.errorCode).toBe('PAYOUT_INCOMPLETE');
    const spentAfterFirst = vault.policy.getSnapshot();
    expect(chain.payoutSlips()).toHaveLength(2);

    const second = toolBody(await client.callTool({ name: 'cryptoslip_batch_payout', arguments: args }));
    expect(second.replayed).toBe(true);
    expect(second.count).toBe(2);
    expect(slipsWithoutKey(chain, '', JSON.stringify(second.outboundLinks))).toEqual([]);
    expect(chain.executorCalls()).toBe(1);
    expect(chain.payoutSlips()).toHaveLength(2);
    expect(vault.policy.getSnapshot().spentDailyUsdMicro).toBe(spentAfterFirst.spentDailyUsdMicro);
    expect(vault.policy.getSnapshot().spendsInLastMinute).toBe(spentAfterFirst.spendsInLastMinute);
    // Delivered with an explicit key: the batch is now returned, and the same key gets the same links again.
    expect(heldEntries(statePath).map((e) => e.state)).toEqual(['returned', 'returned']);
    const third = toolBody(await client.callTool({ name: 'cryptoslip_batch_payout', arguments: args }));
    expect(third.outboundLinks).toEqual(second.outboundLinks);
    expect(chain.executorCalls()).toBe(1);
    await close();
  });

  it('F-CLIENT-222 item 6, PAYOUT_PENDING: while the first authorisation can still land and its slip is not on Base, the call answers PAYOUT_PENDING with the time to call again, and mints and spends nothing', async () => {
    const chain = track({ send: () => 'throw-before-accept' });
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    const { client, close } = await connect(vault);
    const args = { amount: '1.00', noTakeBack: true, idempotencyKey: 'pending-1' };
    const first = toolBody(await client.callTool({ name: 'cryptoslip_pay_human', arguments: args }));
    expect(first.errorCode).toBe('PAYOUT_INCOMPLETE');
    expect(chain.payoutSlips()).toEqual([]);
    const spent = vault.policy.getSnapshot().spentDailyUsdMicro;
    const validBeforeMs = Number(heldEntries(statePath)[0]!.validBefore) * 1000;

    const pending = toolBody(await client.callTool({ name: 'cryptoslip_pay_human', arguments: args }));
    expect(pending.errorCode).toBe('PAYOUT_PENDING');
    const retryAfter = Date.parse(String(/Call again after (\S+Z):/.exec(String(pending.error))?.[1]));
    expect(retryAfter).toBeGreaterThan(validBeforeMs);
    expect(retryAfter).toBeLessThanOrEqual(validBeforeMs + 5 * 60 * 1000);
    expect(chain.executorCalls()).toBe(1);
    expect(chain.mintSends()).toBe(1);
    expect(vault.policy.getSnapshot().spentDailyUsdMicro).toBe(spent);
    expect(heldEntries(statePath).map((e) => e.state)).toEqual(['held']);
    await close();
  });

  it('F-CLIENT-222 item 6, deadline passed: when the authorisation can no longer land and no slip is on Base, the held batch is closed and the call is a new payout', async () => {
    const chain = track({ send: (n) => (n === 0 ? 'throw-before-accept' : 'ok') });
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    const { client, close } = await connect(vault);
    const args = { amount: '1.00', noTakeBack: true, recipientLabel: 'late' };
    expect(toolBody(await client.callTool({ name: 'cryptoslip_pay_human', arguments: args })).errorCode).toBe('PAYOUT_INCOMPLETE');
    const oldBatch = heldEntries(statePath)[0]!.batchId;
    chain.advance(2 * 60 * 60 * 1000);
    const body = toolBody(await client.callTool({ name: 'cryptoslip_pay_human', arguments: args }));
    expect(body.replayed).toBeUndefined();
    expect(body.slipId).toBeTruthy();
    expect(chain.executorCalls()).toBe(2);
    expect(chain.payoutSlips()).toHaveLength(1);
    // The old batch no longer blocks, but its entry stays, marked as not found (plan 3.1 B item 7; the old rule
    // deleted it).
    const old = heldEntries(statePath).filter((e) => e.batchId === oldBatch);
    expect(old.map((e) => [e.state, typeof e.notFoundAt, typeof e.claimPrivateKey])).toEqual([['held', 'string', 'string']]);
    expect(vault.policy.getSnapshot().spendsInLastMinute).toBe(1);
    await close();
  });

  it('F-CLIENT-222 item 6, returned batch: a delivered payout is replayed only for an explicit idempotencyKey; the same arguments without one pay again', async () => {
    const chain = track();
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    const { client, close } = await connect(vault);
    const plain = { amount: '1.00', recipientLabel: 'twice' };
    const a = toolBody(await client.callTool({ name: 'cryptoslip_pay_human', arguments: plain }));
    const b = toolBody(await client.callTool({ name: 'cryptoslip_pay_human', arguments: plain }));
    expect(a.replayed).toBeUndefined();
    expect(b.replayed).toBeUndefined();
    expect(b.slipId).not.toBe(a.slipId);
    expect(chain.executorCalls()).toBe(2);
    // Both are returned and kept for 24 hours (plan 3.1 B item 8; the old rule removed them at once).
    expect(heldEntries(statePath).map((e) => e.state)).toEqual(['returned', 'returned']);

    const keyed = { ...plain, idempotencyKey: 'once-only' };
    const c = toolBody(await client.callTool({ name: 'cryptoslip_pay_human', arguments: keyed }));
    const d = toolBody(await client.callTool({ name: 'cryptoslip_pay_human', arguments: keyed }));
    expect(d.replayed).toBe(true);
    expect(d.outboundSlipUrl).toBe(c.outboundSlipUrl);
    expect(chain.executorCalls()).toBe(3);
    await close();
  });

  it('F-CLIENT-222 item 6, 24 hours: a returned batch leaves the state file after 24 hours, and its key then starts a new payout', async () => {
    const chain = track();
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    const args = { amount: '1.00', idempotencyKey: 'day-1' };
    const first = await vault.payHuman(args);
    expect(heldEntries(statePath).map((e) => e.state)).toEqual(['returned']);
    expect(typeof heldEntries(statePath)[0]!.returnedAt).toBe('string');
    chain.advance(23 * 60 * 60 * 1000);
    await vault.getStatus();
    expect(heldEntries(statePath)).toHaveLength(1);
    chain.advance(61 * 60 * 1000);
    await vault.getStatus();
    expect(heldEntries(statePath)).toEqual([]);
    expect(secretsOf(readState(statePath))).toEqual([]);
    const later = await vault.payHuman(args);
    expect(later.replayed).toBeUndefined();
    expect(later.slipId).not.toBe(first.slipId);
    expect(chain.executorCalls()).toBe(2);
  });

  it('F-CLIENT-222 item 6, abort signal: it is read after the mint (an open request marks the batch returned, a cancelled one leaves it held), and a cancel that arrives before the send stops the payout with nothing sent', async () => {
    // An open request: returned.
    {
      const chain = track();
      const statePath = tempStatePath();
      const { vault } = payoutVault(chain, { stateFilePath: statePath });
      const { client, close } = await connect(vault);
      await client.callTool({ name: 'cryptoslip_pay_human', arguments: { amount: '1.00', idempotencyKey: 'open-1' } });
      expect(heldEntries(statePath).map((e) => e.state)).toEqual(['returned']);
      await close();
      chain.restore();
    }
    // Cancelled while the receipt is awaited: held, with its slip id.
    {
      const { chain, release, reached } = heldChain('receipt');
      const statePath = tempStatePath();
      const { vault } = payoutVault(chain, { stateFilePath: statePath });
      const { client, close } = await connect(vault);
      await cancelledCall(
        client,
        'cryptoslip_pay_human',
        { amount: '1.00', idempotencyKey: 'cancel-1' },
        reached,
        release,
        statePath,
        () => heldEntries(statePath).some((e) => typeof e.slipId === 'string'),
      );
      for (let i = 0; i < 20; i++) await new Promise<void>((r) => setImmediate(r));
      expect(heldEntries(statePath).map((e) => e.state)).toEqual(['held']);
      await close();
      chain.restore();
    }
    // Cancelled before the send: the hook refuses, nothing reaches the chain, and the next call is a new payout.
    {
      const g = gate();
      let holding = true;
      const chain = track({
        at: async (p) => {
          if (p === 'prepare' && holding) {
            holding = false;
            await g.wait;
          }
        },
      });
      const statePath = tempStatePath();
      const { vault } = payoutVault(chain, { stateFilePath: statePath });
      const { client, close } = await connect(vault);
      const args = { amount: '1.00', noTakeBack: true, recipientLabel: 'early-cancel' };
      const ctrl = new AbortController();
      const first = client
        .callTool({ name: 'cryptoslip_pay_human', arguments: args }, undefined, { signal: ctrl.signal })
        .catch(() => 'cancelled');
      await waitFor(() => chain.events.includes('prepare'), 'the prepare step');
      ctrl.abort('Request timed out');
      await first;
      for (let i = 0; i < 5; i++) await new Promise<void>((r) => setImmediate(r));
      g.release();
      // Waits for the payout lock, so the cancelled call is done when this one starts.
      const next = toolBody(await client.callTool({ name: 'cryptoslip_pay_human', arguments: args }));
      expect(next.replayed).toBeUndefined();
      expect(chain.executorCalls()).toBe(2);
      expect(chain.mintSends()).toBe(1);
      expect(chain.payoutSlips()).toHaveLength(1);
      expect(chain.events.filter((e) => e === 'after-hook')).toHaveLength(1);
      await close();
    }
  });

  it('F-CLIENT-222 item 6, progress: notifications/progress is sent while a payout runs only when the client gave a progress token, and never holds a key, a code or a link', async () => {
    const chain = track();
    const statePath = tempStatePath();
    const { vault } = payoutVault(chain, { stateFilePath: statePath });
    const { server } = createCryptoSlipMcpServer({ vault });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const sent: Array<{ method?: string; params?: { progressToken?: unknown; message?: string } }> = [];
    const realSend = serverTransport.send.bind(serverTransport);
    serverTransport.send = async (message, options) => {
      sent.push(message as (typeof sent)[number]);
      return realSend(message, options);
    };
    const client = new Client({ name: 'progress-client', version: '1.0.0' });
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
    const progressSent = () => sent.filter((m) => m.method === 'notifications/progress');

    await client.callTool({ name: 'cryptoslip_batch_payout', arguments: { items: [{ amount: '0.50' }, { amount: '0.50', mode: 'code' }] } });
    expect(progressSent()).toEqual([]);

    const seen: unknown[] = [];
    const res = await client.callTool(
      { name: 'cryptoslip_batch_payout', arguments: { items: [{ amount: '0.60' }, { amount: '0.60', mode: 'code' }] } },
      undefined,
      { onprogress: (p) => seen.push(p) },
    );
    expect(progressSent().length).toBeGreaterThanOrEqual(2);
    expect(seen.length).toBe(progressSent().length);
    const text = JSON.stringify(progressSent()).toLowerCase();
    expect(text).not.toContain('#startapp');
    expect(keyAddressesIn(text).size).toBe(0);
    for (const link of toolBody(res).outboundLinks as Array<{ claimCode?: string }>) {
      if (link.claimCode) expect(text).not.toContain(link.claimCode.toLowerCase());
    }
    await client.close();
    await server.close();
  });
});

