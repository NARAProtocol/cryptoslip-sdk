// Routes of finding F-CLIENT-201 (run sdk-mcp-2026-11-22, fix group 1, lane C).
// The sink: a slip that holds the operator's money is moved on-chain to a key (or the operator wallet is used under
// an operator key) that exists only in process memory, so after a restart nobody can claim or take back that money.
// One test per open route of the record's "Alternative paths" table. Each test title starts with the route number.
//
// No network: the chain is the in-memory mock of mcp.test.ts (copied), and every relay or bundler call is counted.
// No test reads or writes the real home folder: every vault gets its own state path in a temporary folder, or a home
// folder redirected to one (the container tests), and the last test checks that the real default file was not touched.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import util from 'node:util';
import { fileURLToPath } from 'node:url';
import { afterAll, afterEach, describe, expect, it } from 'vitest';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import {
  decodeFunctionData,
  encodeAbiParameters,
  encodeEventTopics,
  keccak256,
  parseAbiParameters,
  stringToHex,
  type Address,
  type Hex,
  type PublicClient,
} from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import {
  CANONICAL_VAULT_V32_ADDRESS,
  CANONICAL_VAULT_V33_ADDRESS,
  CBBTC_BASE_ADDRESS,
  CRYPTO_SLIP_VAULT_V32_ABI,
  NARA_BASE_ADDRESS,
  NATIVE_ETH_ADDRESS,
  RelayGatewayClient,
  USDC_BASE_ADDRESS,
  ZERO_ADDRESS,
  encodeSlipUrl,
  type UserOpCall,
} from '@cryptoslip/sdk';
import {
  PocketSlipVault,
  detectContainerRuntime,
  type PocketSlipVaultConfig,
} from '../../pocketSlip.js';
import { createCryptoSlipMcpServer, startCryptoSlipStdioServer } from '../../server.js';

// The real default state file, worked out before any test redirects the home folder. Only its existence and
// modification time are looked at (never its content), at the start and at the end of this file.
const REAL_DEFAULT_STATE_FILE = path.join(os.homedir(), '.cryptoslip-mcp', 'pocket-state.json');
const statOrNull = (p: string): { mtimeMs: number; size: number } | null => {
  try {
    const s = fs.statSync(p);
    return { mtimeMs: s.mtimeMs, size: s.size };
  } catch {
    return null;
  }
};
const REAL_DEFAULT_BEFORE = statOrNull(REAL_DEFAULT_STATE_FILE);

interface SimulatedSlipRow {
  slipId: bigint;
  asset: Address;
  amount: bigint;
  createdAt: number;
  cancelLockedUntil: bigint;
  creator: Address;
  claimSigner: Address;
  refundBeneficiary: Address;
  refundFeeRequired: boolean;
  nonce: bigint;
  status: number;
}

// Copy of createSimulatedBaseEnvironment in mcp.test.ts, with one change that models the chain: a keep is
// rejected once the slip's nonce has moved (the permit of the URL key was signed for nonce 0).
function createSimulatedBaseEnvironment(initialSlips: SimulatedSlipRow[], vaultAddr: Address = CANONICAL_VAULT_V33_ADDRESS) {
  const slips = new Map<string, SimulatedSlipRow>();
  let nextSlipId = 500n;
  const broadcastedCalls: UserOpCall[] = [];
  // Referral credits per referrer (lower case), so that a withdrawal has something to send.
  const referralCredits = new Map<string, bigint>();
  const receipts = new Map<Hex, { logs: Array<{ address: Address; topics: Hex[]; data: Hex }> }>();
  for (const s of initialSlips) {
    slips.set(s.slipId.toString(), { ...s });
    if (s.slipId >= nextSlipId) nextSlipId = s.slipId + 1n;
  }

  const directBroadcast = async (call: UserOpCall): Promise<Hex> => {
    broadcastedCalls.push(call);
    const txHash = keccak256(stringToHex(`sim-tx-${broadcastedCalls.length}-${call.data.slice(0, 40)}`));
    const decoded = decodeFunctionData({ abi: CRYPTO_SLIP_VAULT_V32_ABI, data: call.data });
    if (decoded.functionName === 'acceptWithPermit') {
      const [slipId, , newClaimSigner, keepEscrowedInVault] = decoded.args;
      const row = slips.get(slipId.toString());
      if (!row || row.status !== 1) throw new Error('InvalidSlipStatus');
      if (row.nonce !== 0n) throw new Error('InvalidNonce');
      row.claimSigner = newClaimSigner;
      row.nonce += 1n;
      if (keepEscrowedInVault) row.refundFeeRequired = true;
      receipts.set(txHash, { logs: [] });
      return txHash;
    }
    if (decoded.functionName === 'splitAndPayWithPermit') {
      const [slipId, paymentAmount, merchant, changeReceiver, newChangeSigner] = decoded.args;
      const row = slips.get(slipId.toString());
      if (!row || row.status !== 1) throw new Error('InvalidSlipStatus');
      row.status = 4;
      row.nonce += 1n;
      const changeAmount = row.amount - paymentAmount;
      let changeSlipId = 0n;
      if (changeAmount > 0n && changeReceiver.toLowerCase() === vaultAddr.toLowerCase()) {
        changeSlipId = nextSlipId++;
        slips.set(changeSlipId.toString(), {
          slipId: changeSlipId,
          asset: row.asset,
          amount: changeAmount,
          createdAt: 1_795_000_000,
          cancelLockedUntil: row.cancelLockedUntil,
          creator: row.creator,
          claimSigner: newChangeSigner,
          refundBeneficiary: newChangeSigner,
          refundFeeRequired: true,
          nonce: 0n,
          status: 1,
        });
      }
      const topics = encodeEventTopics({
        abi: CRYPTO_SLIP_VAULT_V32_ABI,
        eventName: 'SlipSplitAndPaid',
        args: { originalSlipId: slipId, changeSlipId, merchant },
      });
      const data = encodeAbiParameters(parseAbiParameters('uint256, uint256'), [paymentAmount, changeAmount]);
      receipts.set(txHash, { logs: [{ address: vaultAddr, topics: topics as Hex[], data }] });
      return txHash;
    }
    receipts.set(txHash, { logs: [] });
    return txHash;
  };

  const mockPublicClient = {
    getBlock: async () => ({ timestamp: 1_795_000_100n, number: 28_500_000n }),
    getCode: async () => '0x',
    readContract: async (args: { address: Address; functionName: string; args?: readonly unknown[] }) => {
      const idStr = args.args?.[0] !== undefined ? String(args.args[0]) : '';
      const row = slips.get(idStr);
      if (args.functionName === 'slips') {
        if (!row) return [ZERO_ADDRESS, 0n, 0, 0, ZERO_ADDRESS, ZERO_ADDRESS, 0] as const;
        return [row.asset, row.amount, row.createdAt, Number(row.cancelLockedUntil), row.creator, row.claimSigner, row.status] as const;
      }
      if (args.functionName === 'nonces') return row ? row.nonce : 0n;
      if (args.functionName === 'refundBeneficiary') return row ? row.refundBeneficiary : ZERO_ADDRESS;
      if (args.functionName === 'refundFeeRequired') return row ? row.refundFeeRequired : false;
      if (args.functionName === 'referralCredits') return referralCredits.get(String(args.args?.[0]).toLowerCase()) ?? 0n;
      if (args.functionName === 'totalSlips') return nextSlipId - 1n;
      if (args.functionName === 'balanceOf') return 0n;
      throw new Error(`Unhandled readContract: ${args.functionName}`);
    },
    waitForTransactionReceipt: async ({ hash }: { hash: Hex }) => ({
      status: 'success',
      transactionHash: hash,
      blockNumber: 28_500_001n,
      logs: (receipts.get(hash) ?? { logs: [] }).logs,
    }),
  } as unknown as PublicClient;

  // Every relay and bundler request is counted; none may happen in a refused step.
  const offTransportRequests: string[] = [];
  const offlineRelayClient = new RelayGatewayClient({
    fetchFn: async (input: unknown) => {
      offTransportRequests.push(`relay ${String(input)}`);
      return new Response('simulated offline relay', { status: 503 });
    },
  });
  const bundlerFetch = (async (input: unknown) => {
    offTransportRequests.push(`bundler ${String(input)}`);
    return new Response('simulated offline bundler', { status: 503 });
  }) as unknown as typeof fetch;

  return {
    slips,
    referralCredits,
    broadcastedCalls,
    directBroadcast,
    offlineRelayClient,
    bundlerFetch,
    offTransportRequests,
    mockPublicClient,
  };
}

type Env = ReturnType<typeof createSimulatedBaseEnvironment>;

function freshSlipRow(slipId: bigint, claimKey: Hex, overrides: Partial<SimulatedSlipRow> = {}): SimulatedSlipRow {
  const creator = privateKeyToAccount(generatePrivateKey()).address;
  return {
    slipId,
    asset: USDC_BASE_ADDRESS,
    amount: 5_000_000n,
    createdAt: 1_795_000_000,
    cancelLockedUntil: 0n,
    creator,
    claimSigner: privateKeyToAccount(claimKey).address,
    refundBeneficiary: creator,
    refundFeeRequired: false,
    nonce: 0n,
    status: 1,
    ...overrides,
  };
}

function slipUrlFor(id: bigint, claimKey: Hex, vault: 'v33' | 'v32' = 'v33', asset: 'USDC' | 'BTC' | 'ETH' | 'NARA' = 'USDC'): string {
  return encodeSlipUrl({ id: id.toString(), amount: 5, asset, vault, mode: 'open', claimKey }).webUrl;
}

// A mint executor that counts its calls and returns one minted record, so a refused call can be told apart.
function countingExecutor() {
  const calls: unknown[] = [];
  const executor = (async (opts: { items: Array<{ amount: bigint }> }) => {
    calls.push(opts);
    const claimKey = generatePrivateKey();
    const url = encodeSlipUrl({ id: '901', amount: 1, asset: 'USDC', vault: 'v33', mode: 'open', claimKey }).webUrl;
    const tx = keccak256(stringToHex(`routes-mint-${calls.length}`));
    return {
      prepared: {} as never,
      txHashes: [tx],
      mintedSlips: opts.items.map((item, index) => ({
        index,
        slipId: String(901 + index),
        txHash: tx,
        blockNumber: 28_500_010,
        vault: 'v33',
        vaultAddress: CANONICAL_VAULT_V33_ADDRESS,
        creator: privateKeyToAccount(claimKey).address,
        asset: 'USDC',
        grossAmountUnits: item.amount.toString(),
        guaranteedNetClaimUnits: item.amount.toString(),
        humanAmount: 1,
        mode: 'open',
        cancelLockedUntil: 9_999_999_999,
        claimSigner: privateKeyToAccount(claimKey).address,
        payload: 'slip_901',
        url,
        sovereignUrl: url,
        telegramUrl: null,
      })),
      csv: '',
      json: '[]',
    };
  }) as unknown as NonNullable<PocketSlipVaultConfig['customBatchExecutor']>;
  return { calls, executor };
}

const ENV_KEYS = [
  'CRYPTOSLIP_STATE_PATH',
  'CRYPTOSLIP_OPERATOR_KEY',
  'CRYPTOSLIP_URL',
  'HOME',
  'USERPROFILE',
  'KUBERNETES_SERVICE_HOST',
  'container',
] as const;
const savedEnv: Record<string, string | undefined> = {};
for (const k of ENV_KEYS) savedEnv[k] = process.env[k];
// The container variables of the runner itself must not decide a test; tests that need them set them.
delete process.env.KUBERNETES_SERVICE_HOST;
delete process.env.container;

const tempDirs: string[] = [];
const makeTempDir = (prefix: string, parent = os.tmpdir()): string => {
  const dir = fs.mkdtempSync(path.join(parent, prefix));
  tempDirs.push(dir);
  return dir;
};

afterEach(() => {
  for (const k of ENV_KEYS) {
    if (k === 'KUBERNETES_SERVICE_HOST' || k === 'container') {
      delete process.env[k];
      continue;
    }
    if (savedEnv[k] === undefined) delete process.env[k];
    else process.env[k] = savedEnv[k];
  }
  for (const dir of tempDirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});
afterAll(() => {
  for (const k of ENV_KEYS) {
    if (savedEnv[k] === undefined) delete process.env[k];
    else process.env[k] = savedEnv[k];
  }
});

function baseConfig(env: Env, extra: PocketSlipVaultConfig = {}): PocketSlipVaultConfig {
  return {
    publicClient: env.mockPublicClient,
    isContainer: false,
    policy: { maxPerCallUsdMicro: 5_000_000n, maxDailyUsdMicro: 50_000_000n, maxSpendsPerMinute: 50 },
    transportOverrides: {
      directBroadcast: env.directBroadcast,
      relayClient: env.offlineRelayClient,
      bundlerFetch: env.bundlerFetch,
      bundlerUrls: ['https://bundler.invalid/rpc'],
    },
    ...extra,
  };
}

async function errorOf(run: () => Promise<unknown>): Promise<Error & { code?: string }> {
  try {
    await run();
  } catch (err) {
    return err as Error & { code?: string };
  }
  throw new Error('expected the call to be refused, but it went through');
}

function expectNoKeyIn(err: unknown, keys: readonly Hex[]): void {
  const views = [String(err), JSON.stringify(err), util.inspect(err, { depth: 5 }), (err as Error).message];
  for (const key of keys) {
    const bare = key.slice(2).toLowerCase();
    for (const view of views) {
      expect(view.toLowerCase()).not.toContain(bare);
      expect(view.toLowerCase()).not.toContain(bare.slice(0, 24));
    }
  }
}

const sends = (env: Env): number => env.broadcastedCalls.length + env.offTransportRequests.length;

describe('F-CLIENT-201 routes: no irreversible step with a key that will not survive', () => {
  it('F-CLIENT-201 route 1: the published stdio server refuses the eager Boot Auto-Keep with KEY_PERSISTENCE_REQUIRED, sends nothing, and says so on stderr', async () => {
    const claimKey = generatePrivateKey();
    const env = createSimulatedBaseEnvironment([freshSlipRow(201n, claimKey)]);
    const url = slipUrlFor(201n, claimKey);
    process.env.CRYPTOSLIP_STATE_PATH = '';
    delete process.env.CRYPTOSLIP_OPERATOR_KEY;
    process.env.CRYPTOSLIP_URL = url;

    const vault = new PocketSlipVault(baseConfig(env, { slipUrl: url }));
    const written: string[] = [];
    const realWrite = process.stderr.write.bind(process.stderr);
    process.stderr.write = ((chunk: unknown) => {
      written.push(String(chunk));
      return true;
    }) as typeof process.stderr.write;
    let started;
    try {
      started = await startCryptoSlipStdioServer({ vault });
    } finally {
      process.stderr.write = realWrite;
    }
    await started.server.close();

    const stderr = written.join('');
    expect(stderr).toMatch(/KEY_PERSISTENCE_REQUIRED/);
    expect(stderr).toMatch(/State file: none/);
    expect(sends(env)).toBe(0);
    expect(env.slips.get('201')!.nonce).toBe(0n);
    expect(stderr.toLowerCase()).not.toContain(claimKey.slice(2).toLowerCase());
  });

  it('F-CLIENT-201 route 2: a lazy boot through any MCP tool is refused the same way, every time, and sends nothing', async () => {
    const claimKey = generatePrivateKey();
    const env = createSimulatedBaseEnvironment([freshSlipRow(202n, claimKey)]);
    process.env.CRYPTOSLIP_STATE_PATH = '';
    delete process.env.CRYPTOSLIP_OPERATOR_KEY;
    const vault = new PocketSlipVault(baseConfig(env, { slipUrl: slipUrlFor(202n, claimKey) }));
    const { server } = createCryptoSlipMcpServer({ vault });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'f201-route-2', version: '1.0.0' });
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);

    const calls: Array<{ name: string; arguments: Record<string, unknown> }> = [
      { name: 'cryptoslip_status', arguments: {} },
      { name: 'cryptoslip_pay_human', arguments: { amount: '0.50', noTakeBack: true } },
      { name: 'cryptoslip_batch_payout', arguments: { items: [{ amount: '0.50' }] } },
      { name: 'cryptoslip_pay_x402_or_merchant', arguments: { recipient: privateKeyToAccount(generatePrivateKey()).address, amount: '0.25' } },
      { name: 'cryptoslip_reclaim_unclaimed', arguments: { scanOnly: true } },
      { name: 'cryptoslip_withdraw_referrals', arguments: {} },
      { name: 'cryptoslip_status', arguments: {} },
    ];
    for (const call of calls) {
      const res = await client.callTool(call);
      expect(res.isError, call.name).toBe(true);
      const body = JSON.parse((res.content as Array<{ text: string }>)[0]!.text) as { errorCode: string };
      expect(body.errorCode, call.name).toBe('KEY_PERSISTENCE_REQUIRED');
    }
    expect(sends(env)).toBe(0);
    expect(env.slips.get('202')!.nonce).toBe(0n);
    await client.close();
    await server.close();
  });

  it('F-CLIENT-201 route 3: a library vault with stateFilePath "" or only spaces has no disk and refuses the Boot Auto-Keep', async () => {
    for (const blank of ['', '   ', '\t ']) {
      const claimKey = generatePrivateKey();
      const env = createSimulatedBaseEnvironment([freshSlipRow(203n, claimKey)]);
      const vault = new PocketSlipVault(baseConfig(env, { slipUrl: slipUrlFor(203n, claimKey), stateFilePath: blank }));
      expect(vault.stateFilePath, JSON.stringify(blank)).toBeNull();
      const err = await errorOf(() => vault.bootAndRotate());
      expect(err.message).toMatch(/^KEY_PERSISTENCE_REQUIRED/);
      expect(err.code).toBe('KEY_PERSISTENCE_REQUIRED');
      expect(sends(env)).toBe(0);
      expect(env.slips.get('203')!.claimSigner).toBe(privateKeyToAccount(claimKey).address);
      expectNoKeyIn(err, [claimKey]);
    }
  });

  it('F-CLIENT-201 route 8: a space-only CRYPTOSLIP_STATE_PATH means no disk, and a relative path is resolved once to an absolute path that boot writes', async () => {
    // Space only, from the environment.
    {
      const claimKey = generatePrivateKey();
      const env = createSimulatedBaseEnvironment([freshSlipRow(208n, claimKey)]);
      process.env.CRYPTOSLIP_STATE_PATH = '   ';
      const vault = new PocketSlipVault(baseConfig(env, { slipUrl: slipUrlFor(208n, claimKey) }));
      expect(vault.stateFilePath).toBeNull();
      await expect(vault.bootAndRotate()).rejects.toThrow(/KEY_PERSISTENCE_REQUIRED/);
      expect(sends(env)).toBe(0);
    }
    // Relative, from the environment and from the config. The folder sits under the current folder so that the
    // relative form really is relative on every drive layout; it is removed after the test.
    for (const source of ['env', 'config'] as const) {
      const claimKey = generatePrivateKey();
      const env = createSimulatedBaseEnvironment([freshSlipRow(208n, claimKey)]);
      const dir = makeTempDir('.f201-route8-', process.cwd());
      const relative = path.relative(process.cwd(), path.join(dir, 'pocket-state.json'));
      expect(path.isAbsolute(relative)).toBe(false);
      if (source === 'env') process.env.CRYPTOSLIP_STATE_PATH = relative;
      else delete process.env.CRYPTOSLIP_STATE_PATH;
      const vault = new PocketSlipVault(
        baseConfig(env, { slipUrl: slipUrlFor(208n, claimKey), ...(source === 'config' ? { stateFilePath: relative } : {}) }),
      );
      expect(vault.stateFilePath, source).toBe(path.resolve(relative));
      expect(path.isAbsolute(vault.stateFilePath!)).toBe(true);
      const boot = await vault.bootAndRotate();
      expect(boot?.bootRotated).toBe(true);
      const onDisk = JSON.parse(fs.readFileSync(path.join(dir, 'pocket-state.json'), 'utf8')) as { activeClaimSigner: string };
      expect(onDisk.activeClaimSigner).toBe(boot!.activeClaimSigner);
    }
  });

  it('F-CLIENT-201 route 8: the stdio server writes the absolute state path to stderr at boot, with no key in that line', async () => {
    const dir = makeTempDir('.f201-route8-stderr-', process.cwd());
    const relative = path.relative(process.cwd(), path.join(dir, 'pocket-state.json'));
    const opKey = generatePrivateKey();
    const env = createSimulatedBaseEnvironment([]);
    const vault = new PocketSlipVault(baseConfig(env, { slipUrl: '', stateFilePath: relative, operatorPrivateKey: opKey }));
    const written: string[] = [];
    const realWrite = process.stderr.write.bind(process.stderr);
    process.stderr.write = ((chunk: unknown) => {
      written.push(String(chunk));
      return true;
    }) as typeof process.stderr.write;
    let started;
    try {
      started = await startCryptoSlipStdioServer({ vault });
    } finally {
      process.stderr.write = realWrite;
    }
    await started.server.close();
    const line = written.find((l) => l.includes('State file:'));
    expect(line).toBeDefined();
    expect(line).toContain(path.resolve(relative));
    expect(line!.toLowerCase()).not.toContain(opKey.slice(2).toLowerCase());
    expect(line!).not.toMatch(/[0-9a-fA-F]{64}/);
  });

  it('F-CLIENT-201 route 9: in a container the default home-folder path is not durable: boot is refused, both remedies are named, the default file is not written', async () => {
    const home = makeTempDir('f201-route9-home-');
    process.env.HOME = home;
    process.env.USERPROFILE = home;
    expect(path.resolve(os.homedir())).toBe(path.resolve(home)); // never the real home folder
    delete process.env.CRYPTOSLIP_STATE_PATH;
    delete process.env.CRYPTOSLIP_OPERATOR_KEY;
    const defaultFile = path.join(home, '.cryptoslip-mcp', 'pocket-state.json');

    const claimKey = generatePrivateKey();
    const env = createSimulatedBaseEnvironment([freshSlipRow(209n, claimKey)]);
    const vault = new PocketSlipVault(baseConfig(env, { slipUrl: slipUrlFor(209n, claimKey), isContainer: true }));
    expect(vault.stateFilePath).toBe(defaultFile);
    const err = await errorOf(() => vault.bootAndRotate());
    expect(err.code).toBe('KEY_PERSISTENCE_REQUIRED');
    expect(err.message).toMatch(/container/);
    expect(err.message).toMatch(/CRYPTOSLIP_OPERATOR_KEY/);
    expect(err.message).toMatch(/CRYPTOSLIP_STATE_PATH/);
    expect(sends(env)).toBe(0);
    expect(fs.existsSync(defaultFile)).toBe(false);

    // The same through the runtime's own detection (the Kubernetes variable), with nothing injected.
    process.env.KUBERNETES_SERVICE_HOST = '10.0.0.1';
    const detected = new PocketSlipVault({ ...baseConfig(env, { slipUrl: slipUrlFor(209n, claimKey) }), isContainer: undefined });
    await expect(detected.bootAndRotate()).rejects.toThrow(/KEY_PERSISTENCE_REQUIRED/);
    expect(sends(env)).toBe(0);
    expect(fs.existsSync(defaultFile)).toBe(false);

    // Either remedy lets the same container boot as before.
    const volume = makeTempDir('f201-route9-volume-');
    const withPath = new PocketSlipVault(
      baseConfig(env, { slipUrl: slipUrlFor(209n, claimKey), isContainer: true, stateFilePath: path.join(volume, 'pocket-state.json') }),
    );
    expect((await withPath.bootAndRotate())?.bootRotated).toBe(true);
    expect(env.broadcastedCalls.length).toBe(1);

    const claimKey2 = generatePrivateKey();
    const env2 = createSimulatedBaseEnvironment([freshSlipRow(219n, claimKey2)]);
    const withKey = new PocketSlipVault(
      baseConfig(env2, { slipUrl: slipUrlFor(219n, claimKey2), isContainer: true, operatorPrivateKey: generatePrivateKey() }),
    );
    expect((await withKey.bootAndRotate())?.bootRotated).toBe(true);
    expect(env2.broadcastedCalls.length).toBe(1);
  });

  it('F-CLIENT-201 route 9: the container detection reads /.dockerenv, KUBERNETES_SERVICE_HOST and container', () => {
    const none = () => false;
    expect(detectContainerRuntime({}, none)).toBe(false);
    expect(detectContainerRuntime({ KUBERNETES_SERVICE_HOST: '10.96.0.1' }, none)).toBe(true);
    expect(detectContainerRuntime({ container: 'podman' }, none)).toBe(true);
    expect(detectContainerRuntime({ KUBERNETES_SERVICE_HOST: '  ', container: '' }, none)).toBe(false);
    expect(detectContainerRuntime({}, (p) => p === '/.dockerenv')).toBe(true);
  });

  it('F-CLIENT-201 route 10: pay_x402_or_merchant on a pocket whose boot keep was skipped refuses the split with no state file and no operator key', async () => {
    const cases: Array<{ label: string; row: Partial<SimulatedSlipRow>; state: string | null }> = [
      { label: 'nonce 1, path null', row: { nonce: 1n }, state: null },
      { label: 'nonce 1, path ""', row: { nonce: 1n }, state: '' },
      { label: 'nonce 0 with refundFeeRequired, path null', row: { refundFeeRequired: true }, state: null },
    ];
    for (const c of cases) {
      const claimKey = generatePrivateKey();
      const env = createSimulatedBaseEnvironment([freshSlipRow(210n, claimKey, c.row)]);
      const vault = new PocketSlipVault(baseConfig(env, { slipUrl: slipUrlFor(210n, claimKey), stateFilePath: c.state }));
      const boot = await vault.bootAndRotate();
      expect(boot?.bootRotated, c.label).toBe(false);
      const err = await errorOf(() =>
        vault.payMerchantOrX402({ recipient: privateKeyToAccount(generatePrivateKey()).address, amount: '0.25' }),
      );
      expect(err.code, c.label).toBe('KEY_PERSISTENCE_REQUIRED');
      expect(sends(env), c.label).toBe(0);
      expect(env.slips.get('210')!.status, c.label).toBe(1);
      expectNoKeyIn(err, [claimKey]);
    }
  });

  it('F-CLIENT-201 route 11: the funding split of pay_human is refused with no state file and no operator key', async () => {
    const claimKey = generatePrivateKey();
    const env = createSimulatedBaseEnvironment([freshSlipRow(211n, claimKey, { nonce: 1n })]);
    const mint = countingExecutor();
    const vault = new PocketSlipVault(
      baseConfig(env, { slipUrl: slipUrlFor(211n, claimKey), stateFilePath: null, customBatchExecutor: mint.executor }),
    );
    await vault.bootAndRotate();
    const err = await errorOf(() => vault.payHuman({ amount: '0.50', noTakeBack: true }));
    expect(err.code).toBe('KEY_PERSISTENCE_REQUIRED');
    expect(sends(env)).toBe(0);
    expect(mint.calls.length).toBe(0);
    expect(env.slips.get('211')!.status).toBe(1);
  });

  it('F-CLIENT-201 route 12: every use of a generated operator address that will not survive is refused (mint, batch, reclaim, withdraw) and sends nothing', async () => {
    const env = createSimulatedBaseEnvironment([]);
    const mint = countingExecutor();
    const vault = new PocketSlipVault(baseConfig(env, { slipUrl: '', stateFilePath: null, customBatchExecutor: mint.executor }));
    // Give the generated operator address something to act on, so that each refused call would reach the chain
    // without the check: a revocable slip it created (slip 777) and referral credits in its name.
    const operator = (await vault.getStatus()).operatorAddress;
    const reclaimable = freshSlipRow(777n, generatePrivateKey(), { creator: operator, refundBeneficiary: operator });
    env.slips.set('777', reclaimable);
    env.referralCredits.set(operator.toLowerCase(), 1_000_000n);
    const refused: Array<[string, () => Promise<unknown>]> = [
      ['pay_human from the operator wallet', () => vault.payHuman({ amount: '0.50', noTakeBack: true })],
      ['pay_human revocable', () => vault.payHuman({ amount: '0.50' })],
      ['batch_payout', () => vault.batchPayout({ items: [{ amount: '0.50' }, { amount: '0.50', noTakeBack: true }] })],
      ['reclaim one slip', () => vault.reclaimUnclaimed({ slipId: '777' })],
      ['reclaim the first found', () => vault.reclaimUnclaimed({})],
      ['withdraw referrals to the operator address', () => vault.withdrawReferrals({})],
    ];
    for (const [label, run] of refused) {
      const err = await errorOf(run);
      expect(err.code, label).toBe('KEY_PERSISTENCE_REQUIRED');
    }
    expect(sends(env)).toBe(0);
    expect(mint.calls.length).toBe(0);
    expect(env.slips.get('777')!.status).toBe(1);
    // Read-only steps still answer.
    const status = await vault.getStatus();
    expect(status.initialized).toBe(true);
    const scan = await vault.reclaimUnclaimed({ scanOnly: true });
    expect(scan.mode).toBe('scan');
    expect(sends(env)).toBe(0);
  });

  it('F-CLIENT-201 route 12: with a usable state file, the generated operator key is on disk before boot returns, so the address that status shows survives a restart', async () => {
    const dir = makeTempDir('f201-route12-');
    const stateFilePath = path.join(dir, 'pocket-state.json');
    const env = createSimulatedBaseEnvironment([]);
    const vault = new PocketSlipVault(baseConfig(env, { slipUrl: '', stateFilePath }));
    const status = await vault.getStatus();
    const onDisk = JSON.parse(fs.readFileSync(stateFilePath, 'utf8')) as { operatorPrivateKey: Hex; operatorAddress: string };
    expect(privateKeyToAccount(onDisk.operatorPrivateKey).address).toBe(status.operatorAddress);
    const restarted = new PocketSlipVault(baseConfig(env, { slipUrl: '', stateFilePath }));
    expect((await restarted.getStatus()).operatorAddress).toBe(status.operatorAddress);
  });

  it('F-CLIENT-201 route 13: with a walletClient, pay_x402_or_merchant still refuses (its change key comes from the generated key), and pay_human from the wallet goes on', async () => {
    const claimKey = generatePrivateKey();
    const env = createSimulatedBaseEnvironment([freshSlipRow(213n, claimKey, { nonce: 1n })]);
    const walletAccount = privateKeyToAccount(generatePrivateKey());
    const walletClient = { account: walletAccount, chain: { id: 8453 } } as unknown as NonNullable<PocketSlipVaultConfig['walletClient']>;
    const mint = countingExecutor();
    const vault = new PocketSlipVault(
      baseConfig(env, { slipUrl: slipUrlFor(213n, claimKey), stateFilePath: null, walletClient, customBatchExecutor: mint.executor }),
    );
    await vault.bootAndRotate();
    const err = await errorOf(() =>
      vault.payMerchantOrX402({ recipient: privateKeyToAccount(generatePrivateKey()).address, amount: '0.25' }),
    );
    expect(err.code).toBe('KEY_PERSISTENCE_REQUIRED');
    expect(sends(env)).toBe(0);
    expect(env.slips.get('213')!.status).toBe(1);

    // The wallet's own key signs this mint and no generated key is involved, so it is not refused.
    const paid = await vault.payHuman({ amount: '0.50', noTakeBack: true });
    expect(paid.slipId).toBe('901');
    expect(mint.calls.length).toBe(1);
  });

  it('F-CLIENT-201 route 18: two vaults on one new state file boot at the same time; the one that loses the create race uses the winner operator key, and a restart reaches the slip', async () => {
    const dir = makeTempDir('f201-route18-');
    const stateFilePath = path.join(dir, 'pocket-state.json');
    const claimKey = generatePrivateKey();
    const env = createSimulatedBaseEnvironment([freshSlipRow(218n, claimKey)]);
    const url = slipUrlFor(218n, claimKey);
    // Both are built before any file exists, so each makes its own key in its constructor.
    const a = new PocketSlipVault(baseConfig(env, { slipUrl: url, stateFilePath }));
    const b = new PocketSlipVault(baseConfig(env, { slipUrl: url, stateFilePath }));
    const results = await Promise.allSettled([a.bootAndRotate(), b.bootAndRotate()]);
    expect(results.some((r) => r.status === 'fulfilled')).toBe(true);
    expect(env.slips.get('218')!.nonce).toBe(1n); // one keep landed

    const onDisk = JSON.parse(fs.readFileSync(stateFilePath, 'utf8')) as { operatorPrivateKey: Hex; operatorAddress: Address };
    const diskOperator = privateKeyToAccount(onDisk.operatorPrivateKey).address;
    expect((await a.getStatus()).operatorAddress).toBe(diskOperator);
    expect((await b.getStatus()).operatorAddress).toBe(diskOperator);

    // A restart from the file alone reaches the slip on-chain and sends nothing new.
    const before = env.broadcastedCalls.length;
    const restarted = new PocketSlipVault(baseConfig(env, { slipUrl: url, stateFilePath }));
    const boot = await restarted.bootAndRotate();
    expect(boot?.activeClaimSigner).toBe(env.slips.get('218')!.claimSigner);
    expect(env.broadcastedCalls.length).toBe(before);
  });

  it('F-CLIENT-201 route 18: a vault built before another process created the state file adopts that file instead of replacing it', async () => {
    const dir = makeTempDir('f201-route18b-');
    const stateFilePath = path.join(dir, 'pocket-state.json');
    const env = createSimulatedBaseEnvironment([]);
    const late = new PocketSlipVault(baseConfig(env, { slipUrl: '', stateFilePath }));
    const first = new PocketSlipVault(baseConfig(env, { slipUrl: '', stateFilePath }));
    const firstStatus = await first.getStatus();
    const bytes = fs.readFileSync(stateFilePath);
    const lateStatus = await late.getStatus();
    expect(lateStatus.operatorAddress).toBe(firstStatus.operatorAddress);
    expect(fs.readFileSync(stateFilePath).equals(bytes)).toBe(true);
  });

  it('F-CLIENT-201 route 19: after a refusal the slip still answers to its link, so the same server set up correctly boots and keeps it', async () => {
    const claimKey = generatePrivateKey();
    const env = createSimulatedBaseEnvironment([freshSlipRow(229n, claimKey)]);
    const url = slipUrlFor(229n, claimKey);
    // The empty path of the record (null was refused already at the baseline). Each retry, direct or through a
    // tool, asks again and sends nothing, so the link keeps working until the operator corrects the setup.
    const vault = new PocketSlipVault(baseConfig(env, { slipUrl: url, stateFilePath: '' }));
    for (let i = 0; i < 3; i++) {
      await expect(vault.bootAndRotate()).rejects.toThrow(/KEY_PERSISTENCE_REQUIRED/);
      await expect(vault.getStatus()).rejects.toThrow(/KEY_PERSISTENCE_REQUIRED/);
    }
    expect(sends(env)).toBe(0);
    expect(env.slips.get('229')!.claimSigner).toBe(privateKeyToAccount(claimKey).address);
    const fixed = new PocketSlipVault(baseConfig(env, { slipUrl: url, stateFilePath: null, operatorPrivateKey: generatePrivateKey() }));
    expect((await fixed.bootAndRotate())?.bootRotated).toBe(true);
  });

  it('F-CLIENT-201 route 21: the refusal does not depend on the vault version or the asset (v33 and v32; USDC, cbBTC, ETH, NARA)', async () => {
    const assets: Array<{ link: 'USDC' | 'BTC' | 'ETH' | 'NARA'; address: Address; amount: bigint }> = [
      { link: 'USDC', address: USDC_BASE_ADDRESS, amount: 5_000_000n },
      { link: 'BTC', address: CBBTC_BASE_ADDRESS, amount: 50_000n },
      { link: 'ETH', address: NATIVE_ETH_ADDRESS, amount: 2_000_000_000_000_000n },
      { link: 'NARA', address: NARA_BASE_ADDRESS, amount: 5_000_000_000_000_000_000n },
    ];
    for (const vaultTag of ['v33', 'v32'] as const) {
      for (const a of assets) {
        const label = `${vaultTag} ${a.link}`;
        const claimKey = generatePrivateKey();
        const env = createSimulatedBaseEnvironment(
          [freshSlipRow(221n, claimKey, { asset: a.address, amount: a.amount })],
          vaultTag === 'v33' ? CANONICAL_VAULT_V33_ADDRESS : CANONICAL_VAULT_V32_ADDRESS,
        );
        const keepVault = new PocketSlipVault(baseConfig(env, { slipUrl: slipUrlFor(221n, claimKey, vaultTag, a.link), stateFilePath: '' }));
        const err = await errorOf(() => keepVault.bootAndRotate());
        expect(err.code, label).toBe('KEY_PERSISTENCE_REQUIRED');
        expect(sends(env), label).toBe(0);

        const keptKey = generatePrivateKey();
        const env2 = createSimulatedBaseEnvironment(
          [freshSlipRow(222n, keptKey, { asset: a.address, amount: a.amount, nonce: 1n })],
          vaultTag === 'v33' ? CANONICAL_VAULT_V33_ADDRESS : CANONICAL_VAULT_V32_ADDRESS,
        );
        const splitVault = new PocketSlipVault(baseConfig(env2, { slipUrl: slipUrlFor(222n, keptKey, vaultTag, a.link), stateFilePath: null }));
        await splitVault.bootAndRotate();
        const splitErr = await errorOf(() =>
          splitVault.payMerchantOrX402({ recipient: privateKeyToAccount(generatePrivateKey()).address, amount: '1', amountIsAtomic: true }),
        );
        expect(splitErr.code, label).toBe('KEY_PERSISTENCE_REQUIRED');
        expect(sends(env2), label).toBe(0);
      }
    }
  });

  it('F-CLIENT-201 route 22: an operator key of spaces only counts as no operator key, and the Boot Auto-Keep is refused', async () => {
    const claimKey = generatePrivateKey();
    const env = createSimulatedBaseEnvironment([freshSlipRow(232n, claimKey)]);
    process.env.CRYPTOSLIP_OPERATOR_KEY = '    ';
    process.env.CRYPTOSLIP_STATE_PATH = '';
    const vault = new PocketSlipVault(baseConfig(env, { slipUrl: slipUrlFor(232n, claimKey) }));
    await expect(vault.bootAndRotate()).rejects.toThrow(/KEY_PERSISTENCE_REQUIRED/);
    expect(sends(env)).toBe(0);
    expect(() => new PocketSlipVault(baseConfig(env, { stateFilePath: null, operatorPrivateKey: '' as Hex }))).toThrow(
      /32-byte hex private key/,
    );
  });

  it('F-CLIENT-201 route 23: a state file that exists and cannot be read stops the vault with STATE_FILE_UNREADABLE and the path, and stays byte-identical', () => {
    const opKey = generatePrivateKey();
    const good = JSON.stringify({
      version: 1,
      originalLineageHash: `0x${'00'.repeat(32)}`,
      activeSlipId: null,
      vault: 'v33',
      asset: 'USDC',
      operatorPrivateKey: opKey,
      operatorAddress: privateKeyToAccount(opKey).address,
      bootRotated: false,
      updatedAt: new Date(0).toISOString(),
      createdRevocableSlipIds: [],
    });
    const variants: Array<[string, string]> = [
      ['truncated', good.slice(0, Math.floor(good.length * 0.6))],
      ['empty', ''],
      ['not JSON', 'operator key was here\n'],
      ['unknown version', good.replace('"version":1', '"version":2')],
      ['no version', good.replace('"version":1,', '')],
      ['an array', '[1,2,3]'],
      ['no operator key', good.replace(`"operatorPrivateKey":"${opKey}",`, '')],
      ['a malformed operator key', good.replace(opKey, `${opKey.slice(0, 40)}zz`)],
    ];
    const env = createSimulatedBaseEnvironment([]);
    for (const [label, content] of variants) {
      const dir = makeTempDir('f201-route23-');
      const stateFilePath = path.join(dir, 'pocket-state.json');
      fs.writeFileSync(stateFilePath, content);
      const before = fs.readFileSync(stateFilePath);
      let caught: (Error & { code?: string }) | undefined;
      try {
        new PocketSlipVault(baseConfig(env, { slipUrl: '', stateFilePath }));
      } catch (err) {
        caught = err as Error & { code?: string };
      }
      expect(caught, label).toBeDefined();
      expect(caught!.code, label).toBe('STATE_FILE_UNREADABLE');
      expect(caught!.message, label).toMatch(/^STATE_FILE_UNREADABLE/);
      expect(caught!.message, label).toContain(stateFilePath);
      expectNoKeyIn(caught, [opKey]);
      expect(fs.readFileSync(stateFilePath).equals(before), label).toBe(true);
      expect(fs.readdirSync(dir), label).toEqual(['pocket-state.json']);
    }
  });

  it('F-CLIENT-201 route 23: a state file that turns unreadable after start is never replaced by a later write', async () => {
    const dir = makeTempDir('f201-route23b-');
    const stateFilePath = path.join(dir, 'pocket-state.json');
    const claimKey = generatePrivateKey();
    const env = createSimulatedBaseEnvironment([freshSlipRow(233n, claimKey, { nonce: 1n, amount: 5_000_000n })]);
    const vault = new PocketSlipVault(baseConfig(env, { slipUrl: slipUrlFor(233n, claimKey), stateFilePath }));
    await vault.bootAndRotate();
    fs.writeFileSync(stateFilePath, '{"version":1,"operatorPri');
    const before = fs.readFileSync(stateFilePath);
    const err = await errorOf(() =>
      vault.payMerchantOrX402({ recipient: privateKeyToAccount(generatePrivateKey()).address, amount: '0.25' }),
    );
    expect(err.code).toBe('STATE_FILE_UNREADABLE');
    expect(fs.readFileSync(stateFilePath).equals(before)).toBe(true);
    expect(sends(env)).toBe(0);
    expect(env.slips.get('233')!.status).toBe(1);
  });

  it('F-CLIENT-201 route 23: the command-line server stops with STATE_FILE_UNREADABLE and the path, and leaves the file byte-identical', async () => {
    const testDir = path.dirname(fileURLToPath(import.meta.url));
    const cliDistPath = path.resolve(testDir, '../../../dist/cli.js');
    expect(fs.existsSync(cliDistPath), 'run the suite with npm test, which builds first').toBe(true);
    const dir = makeTempDir('f201-route23-cli-');
    const stateFilePath = path.join(dir, 'pocket-state.json');
    fs.writeFileSync(stateFilePath, '{"version":1,"activeSlipId":"5","operatorPrivateKey":"0x12');
    const before = fs.readFileSync(stateFilePath);
    const { code, stderr } = await new Promise<{ code: number | null; stderr: string }>((resolve, reject) => {
      const child = spawn(process.execPath, [cliDistPath], {
        stdio: ['pipe', 'pipe', 'pipe'],
        // No funding link, so the server never reaches the chain; the state file alone decides.
        env: { ...process.env, CRYPTOSLIP_URL: '', CRYPTOSLIP_STATE_PATH: stateFilePath },
      });
      let err = '';
      child.stderr.setEncoding('utf8');
      child.stderr.on('data', (c: string) => (err += c));
      const timer = setTimeout(() => {
        child.kill();
        reject(new Error(`the server did not stop within 120s: ${err}`));
      }, 120_000);
      child.on('exit', (exitCode) => {
        clearTimeout(timer);
        resolve({ code: exitCode, stderr: err });
      });
      child.on('error', reject);
    });
    expect(code).toBe(1);
    expect(stderr).toMatch(/STATE_FILE_UNREADABLE/);
    expect(stderr).toContain(stateFilePath);
    expect(fs.readFileSync(stateFilePath).equals(before)).toBe(true);
  }, 130_000);

  it('F-CLIENT-201: a correct operator sees no change: an explicit state path or an operator key boots and keeps as before', async () => {
    const dir = makeTempDir('f201-correct-');
    for (const config of [
      { stateFilePath: path.join(dir, 'pocket-state.json') },
      { stateFilePath: null, operatorPrivateKey: generatePrivateKey() },
      { stateFilePath: '', operatorPrivateKey: generatePrivateKey() },
    ] as PocketSlipVaultConfig[]) {
      const claimKey = generatePrivateKey();
      const env = createSimulatedBaseEnvironment([freshSlipRow(240n, claimKey)]);
      const vault = new PocketSlipVault(baseConfig(env, { slipUrl: slipUrlFor(240n, claimKey), ...config }));
      const boot = await vault.bootAndRotate();
      expect(boot?.bootRotated).toBe(true);
      expect(env.broadcastedCalls.length).toBe(1);
    }
  });

  it('F-CLIENT-201: no test of this file touched the real default state file in the home folder', () => {
    expect(statOrNull(REAL_DEFAULT_STATE_FILE)).toEqual(REAL_DEFAULT_BEFORE);
  });
});
