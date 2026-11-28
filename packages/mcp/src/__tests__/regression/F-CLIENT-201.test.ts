// PoC for finding F-CLIENT-201 (run sdk-mcp-2026-11-22).
// Claim: CRYPTOSLIP_STATE_PATH="" with no operator key is treated as "no disk" by the read and write paths
// (packages/mcp/src/pocketSlip.ts:415 and :430), but the KEY_PERSISTENCE_REQUIRED guard at :817 only tests
// `=== null`. So Boot Auto-Keep rotates the slip to a key that exists only in memory.
// This test asserts the SECURE behaviour: boot must refuse before any keep is broadcast.
// No network: the chain is the same in-memory mock that packages/mcp/src/__tests__/mcp.test.ts uses (trimmed copy).
import { afterEach, beforeEach, expect, it } from 'vitest';
import {
  decodeFunctionData,
  keccak256,
  stringToHex,
  type Address,
  type Hex,
  type PublicClient,
} from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import {
  CRYPTO_SLIP_VAULT_V32_ABI,
  RelayGatewayClient,
  USDC_BASE_ADDRESS,
  ZERO_ADDRESS,
  encodeSlipUrl,
  type UserOpCall,
} from '@cryptoslip/sdk';
import { PocketSlipVault } from '../../pocketSlip.js';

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

// Minimum copy of createSimulatedBaseEnvironment (mcp.test.ts:54-202): only the keep path (acceptWithPermit).
function createSimulatedBaseEnvironment(initialSlips: SimulatedSlipRow[]) {
  const slips = new Map<string, SimulatedSlipRow>();
  let nextSlipId = 500n;
  const broadcastedCalls: UserOpCall[] = [];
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
      row.claimSigner = newClaimSigner;
      row.nonce += 1n;
      if (keepEscrowedInVault) row.refundFeeRequired = true;
      return txHash;
    }
    throw new Error(`PoC mock: unexpected broadcast ${decoded.functionName}`);
  };

  const mockPublicClient = {
    getBlock: async () => ({ timestamp: 1_795_000_100n, number: 28_500_000n }),
    getCode: async () => '0x',
    readContract: async (args: { address: Address; functionName: string; args?: readonly unknown[] }) => {
      const idStr = args.args?.[0] !== undefined ? String(args.args[0]) : '';
      const row = slips.get(idStr);
      if (args.functionName === 'slips') {
        if (!row) return [ZERO_ADDRESS, 0n, 0, 0, ZERO_ADDRESS, ZERO_ADDRESS, 0] as const;
        return [
          row.asset,
          row.amount,
          row.createdAt,
          Number(row.cancelLockedUntil),
          row.creator,
          row.claimSigner,
          row.status,
        ] as const;
      }
      if (args.functionName === 'nonces') return row ? row.nonce : 0n;
      if (args.functionName === 'refundBeneficiary') return row ? row.refundBeneficiary : ZERO_ADDRESS;
      if (args.functionName === 'refundFeeRequired') return row ? row.refundFeeRequired : false;
      if (args.functionName === 'referralCredits') return 0n;
      if (args.functionName === 'totalSlips') return nextSlipId - 1n;
      if (args.functionName === 'balanceOf') return 0n;
      throw new Error(`Unhandled readContract: ${args.functionName}`);
    },
    waitForTransactionReceipt: async ({ hash }: { hash: Hex }) => ({
      status: 'success',
      transactionHash: hash,
      blockNumber: 28_500_001n,
      logs: [],
    }),
  } as unknown as PublicClient;

  const offlineRelayClient = new RelayGatewayClient({
    fetchFn: async () => new Response('simulated offline relay', { status: 503 }),
  });

  return { slips, broadcastedCalls, directBroadcast, offlineRelayClient, mockPublicClient };
}

const ENV_KEYS = ['CRYPTOSLIP_STATE_PATH', 'CRYPTOSLIP_OPERATOR_KEY', 'CRYPTOSLIP_URL'] as const;
const savedEnv: Record<string, string | undefined> = {};

beforeEach(() => {
  for (const k of ENV_KEYS) savedEnv[k] = process.env[k];
});
afterEach(() => {
  for (const k of ENV_KEYS) {
    if (savedEnv[k] === undefined) delete process.env[k];
    else process.env[k] = savedEnv[k];
  }
});

it('F-CLIENT-201: with CRYPTOSLIP_STATE_PATH set to an empty string and no operator key, boot refuses the Boot Auto-Keep with KEY_PERSISTENCE_REQUIRED and broadcasts nothing', async () => {
  // The operator setup of the attack sequence, step 1: stateless mode, no operator key.
  process.env.CRYPTOSLIP_STATE_PATH = '';
  delete process.env.CRYPTOSLIP_OPERATOR_KEY;
  delete process.env.CRYPTOSLIP_URL;

  const creator = privateKeyToAccount(generatePrivateKey()).address;
  const initialClaimKey = generatePrivateKey();
  const initialClaimAddr = privateKeyToAccount(initialClaimKey).address;

  const { slips, broadcastedCalls, directBroadcast, offlineRelayClient, mockPublicClient } =
    createSimulatedBaseEnvironment([
      {
        slipId: 201n,
        asset: USDC_BASE_ADDRESS,
        amount: 5_000_000n, // $5.00 USDC
        createdAt: 1_795_000_000,
        cancelLockedUntil: 0n,
        creator,
        claimSigner: initialClaimAddr,
        refundBeneficiary: creator,
        refundFeeRequired: false,
        nonce: 0n,
        status: 1,
      },
    ]);

  const { webUrl } = encodeSlipUrl({
    id: '201',
    amount: 5,
    asset: 'USDC',
    vault: 'v33',
    mode: 'open',
    claimKey: initialClaimKey,
  });

  // No stateFilePath in the config: the constructor takes CRYPTOSLIP_STATE_PATH from the environment
  // (pocketSlip.ts:358-362), exactly as the published server does (server.ts:84).
  const pocket = new PocketSlipVault({
    slipUrl: webUrl,
    publicClient: mockPublicClient,
    transportOverrides: { directBroadcast, relayClient: offlineRelayClient },
  });

  // Step 2: start the server.
  let firstBoot: string;
  let firstBootError = '';
  try {
    const res = await pocket.bootAndRotate();
    firstBoot = `boot SUCCEEDED: bootRotated=${String(res?.bootRotated)}, balanceUnits=${res?.balanceUnits}, operatorAddress=${res?.operatorAddress}`;
  } catch (err) {
    firstBootError = err instanceof Error ? err.message : String(err);
    firstBoot = `boot rejected: ${firstBootError}`;
  }

  const row = slips.get('201')!;
  const onChainSigner = row.claimSigner;
  const rotated = onChainSigner.toLowerCase() !== initialClaimAddr.toLowerCase();

  // Steps 3-4, only to show the consequence when the guard did not hold: a restarted process
  // (same env, fresh random operator key) cannot reach the slip any more.
  let restart = 'not attempted (no rotation happened)';
  if (rotated) {
    const restarted = new PocketSlipVault({
      slipUrl: webUrl,
      publicClient: mockPublicClient,
      transportOverrides: { directBroadcast, relayClient: offlineRelayClient },
    });
    try {
      const res2 = await restarted.bootAndRotate();
      restart = `restart booted: slipId=${res2?.slipId}, activeClaimSigner=${res2?.activeClaimSigner}`;
    } catch (err) {
      restart = `restart rejected: ${err instanceof Error ? err.message : String(err)}`;
    }
  }

  const report =
    `expected boot to refuse with KEY_PERSISTENCE_REQUIRED and broadcast nothing, but: ${firstBoot}. ` +
    `pocket.stateFilePath=${JSON.stringify(pocket.stateFilePath)}. ` +
    `Keep broadcasts=${broadcastedCalls.length}. ` +
    `Slip #201 ($5.00 USDC, ${row.amount} raw) claimSigner: was ${initialClaimAddr}, now ${onChainSigner} (nonce ${row.nonce}). ` +
    `With an empty stateFilePath the write path (pocketSlip.ts:430) skips the disk, so the new claim key lived only in that process. ` +
    `After a restart with the same env: ${restart}.`;

  expect(firstBootError, report).toMatch(/KEY_PERSISTENCE_REQUIRED/);
  expect(broadcastedCalls.length, report).toBe(0);
  expect(rotated, report).toBe(false);
  expect(row.nonce, report).toBe(0n);
});
