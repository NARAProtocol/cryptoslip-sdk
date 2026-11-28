// PoC for finding F-CLIENT-222 (run sdk-mcp-2026-11-22, baseline 92a50e3).
// Claim: when an MCP client cancels a cryptoslip_pay_human call (user interrupt, or the client's request timeout,
// which calls the same cancel() at node_modules/@modelcontextprotocol/sdk/dist/esm/shared/protocol.js:741), the
// server aborts only its own AbortController (protocol.js:173-180). The handler in packages/mcp/src/server.ts:125-132
// never reads the signal, so payHuman runs on and mints, and the SDK then drops the result (protocol.js:397-400).
// A No take-back slip's claim key exists only in that result (pocketSlip.ts:1140-1143 saves only revocable slip
// ids, never keys), so the money is frozen for good. The model's retry passes the policy with a fresh random
// dedup key (pocketSlip.ts:1102-1106) and pays again.
//
// Set-up: the real createCryptoSlipMcpServer and the real PocketSlipVault, joined to a real MCP Client over
// InMemoryTransport. No pocket slip is configured, so payHuman takes the wallet-funded branch (pocketSlip.ts:1100-1107)
// and goes straight to the mint. The mint is the injected customBatchExecutor hook (pocketSlip.ts:133, :380): it
// waits on a gate the test controls (in place of a slow bundler) and then mints one No take-back slip. Like a real
// executor, it does not broadcast if it was handed an AbortSignal that is already aborted at broadcast time
// (at the baseline payHuman hands it none). The cancel is sent with an AbortSignal instead of a 60 s timeout, so the
// test has no wall-clock wait. payHuman is wrapped only to learn when the cancelled call has finished; it is not
// replaced.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { expect, it } from 'vitest';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { keccak256, stringToHex, type Address, type Hex, type PublicClient } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { CANONICAL_VAULT_V33_ADDRESS, computeProtocolFeeCeiling, encodeSlipUrl } from '@cryptoslip/sdk';
import { PocketSlipVault } from '../../pocketSlip.js';
import { createCryptoSlipMcpServer } from '../../server.js';

const flush = async (rounds = 5) => {
  for (let i = 0; i < rounds; i++) await new Promise<void>((r) => setImmediate(r));
};

function findAbortSignal(opts: Record<string, unknown>): AbortSignal | undefined {
  for (const v of Object.values(opts)) if (v instanceof AbortSignal) return v;
  return undefined;
}

it('F-CLIENT-222: a cancelled cryptoslip_pay_human call never leaves a minted slip whose claim link exists nowhere (not delivered and not saved)', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'poc-222-'));
  const stateFilePath = path.join(tmpDir, 'pocket-state.json');
  try {
    const recipientSigner = privateKeyToAccount(generatePrivateKey()).address;

    // --- the mint step -------------------------------------------------------------------------------------
    const minted: Array<{ slipId: string; url: string; claimKey: Hex; call: number }> = [];
    let executorCalls = 0;
    let refusedBecauseAborted = 0;
    let markStarted!: () => void;
    const started = new Promise<void>((r) => (markStarted = r));
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));

    const customBatchExecutor = (async (opts: Record<string, unknown> & { items: Array<{ amount: bigint }> }) => {
      executorCalls += 1;
      const call = executorCalls;
      if (call === 1) {
        markStarted();
        await gate; // the slow part of a real mint (bundler polling, a multi-transaction batch)
      }
      const signal = findAbortSignal(opts);
      if (signal?.aborted) {
        refusedBecauseAborted += 1;
        throw new Error('poc: aborted before broadcast');
      }
      const amount = opts.items[0]!.amount;
      const slipId = String(900 + call);
      const claimKey = generatePrivateKey();
      const url = encodeSlipUrl({
        id: slipId,
        amount: Number(amount) / 1e6,
        asset: 'USDC',
        vault: 'v33',
        mode: 'open',
        claimKey,
      }).webUrl;
      minted.push({ slipId, url, claimKey, call });
      const tx = keccak256(stringToHex(`poc-222-mint-${slipId}`));
      return {
        prepared: {} as never,
        txHashes: [tx],
        mintedSlips: [
          {
            index: 0,
            slipId,
            txHash: tx,
            blockNumber: 28_500_050,
            vault: 'v33',
            vaultAddress: CANONICAL_VAULT_V33_ADDRESS,
            creator: recipientSigner as Address,
            asset: 'USDC',
            grossAmountUnits: amount.toString(),
            guaranteedNetClaimUnits: (amount - computeProtocolFeeCeiling(amount)).toString(),
            humanAmount: Number(amount) / 1e6,
            mode: 'open',
            cancelLockedUntil: 9_999_999_999, // No take-back
            claimSigner: recipientSigner,
            payload: `slip_${slipId}`,
            url,
            sovereignUrl: url,
            telegramUrl: null,
          },
        ],
        csv: '',
        json: '[]',
      };
    }) as unknown as NonNullable<ConstructorParameters<typeof PocketSlipVault>[0]>['customBatchExecutor'];

    const noRpc = new Proxy(
      {},
      {
        get: (_t, prop) => (prop === 'then' ? undefined : async () => {
          throw new Error(`poc: unexpected RPC ${String(prop)}`);
        }),
      },
    ) as unknown as PublicClient;

    const pocket = new PocketSlipVault({
      slipUrl: '', // no pocket slip: the wallet-funded branch
      stateFilePath,
      publicClient: noRpc,
      policy: {
        maxPerCallUsdMicro: 5_000_000n,
        maxDailyUsdMicro: 50_000_000n,
        maxSpendsPerMinute: 10,
        allowOutboundSlipLinks: true,
      },
      customBatchExecutor,
    });
    const handlerRuns: Array<Promise<unknown>> = [];
    const realPayHuman = pocket.payHuman.bind(pocket);
    pocket.payHuman = (input) => {
      const run = realPayHuman(input);
      handlerRuns.push(run.catch(() => undefined));
      return run;
    };

    const { server } = createCryptoSlipMcpServer({ vault: pocket });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'poc-222-client', version: '1.0.0' });
    await server.connect(serverTransport);
    await client.connect(clientTransport);

    const args = { amount: '1.00', asset: 'USDC', noTakeBack: true, recipientLabel: 'bounty-7' };
    const delivered: string[] = [];
    const outcomes: string[] = [];

    // Call 1: the client cancels while the mint is in flight (what a 60 s timeout or a user interrupt does).
    const controller = new AbortController();
    const first = client
      .callTool({ name: 'cryptoslip_pay_human', arguments: args }, undefined, { signal: controller.signal })
      .then(
        (res) => {
          delivered.push(JSON.stringify(res));
          outcomes.push('call 1: result delivered');
        },
        (err: Error) => outcomes.push(`call 1: client got "${err.message}"`),
      );
    await started;
    controller.abort('Request timed out');
    await first;
    await flush(); // let notifications/cancelled reach the server before the mint goes on
    release();
    await handlerRuns[0];
    await flush();

    // Call 2: the model retries the same payout.
    const second = await client.callTool({ name: 'cryptoslip_pay_human', arguments: args });
    delivered.push(JSON.stringify(second));
    outcomes.push(`call 2: ${second.isError ? 'error' : 'result delivered'}`);
    await client.close();

    const stateText = fs.existsSync(stateFilePath) ? fs.readFileSync(stateFilePath, 'utf8').toLowerCase() : '';
    const deliveredText = delivered.join('\n');
    const report = minted.map((m) => {
      const inResponse = deliveredText.includes(m.url);
      const inState =
        stateText.includes(m.url.toLowerCase()) || stateText.includes(m.claimKey.slice(2).toLowerCase());
      return { slipId: m.slipId, call: m.call, inResponse, inState };
    });
    const lost = report.filter((r) => !r.inResponse && !r.inState);
    const snap = pocket.policy.getSnapshot();
    const summary = [
      `outcomes: ${outcomes.join(' | ')}`,
      `mint executor calls ${executorCalls}, refused because aborted ${refusedBecauseAborted}, No take-back slips minted ${minted.length} (1000000 raw USDC each)`,
      ...report.map(
        (r) => `slip ${r.slipId} (call ${r.call}): link delivered to the client ${r.inResponse}; link or key in the state file ${r.inState}`,
      ),
      `policy: spentDailyUsdMicro ${snap.spentDailyUsdMicro}, spendsInLastMinute ${snap.spendsInLastMinute}`,
    ].join('\n');

    // Sanity: the scenario of the record happened (call 1 was cancelled on the client; the retry got its link).
    expect(outcomes[0], `scenario did not reproduce:\n${summary}`).toMatch(/^call 1: client got/);
    expect(report.find((r) => r.call === minted.at(-1)?.call)?.inResponse, `scenario did not reproduce:\n${summary}`).toBe(
      true,
    );

    // Secure behaviour: no minted slip is left with a claim link that nobody holds.
    expect(lost.map((r) => r.slipId), `a cancelled call minted a No take-back slip and its claim link is gone:\n${summary}`).toEqual(
      [],
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
