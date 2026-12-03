#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { parseGwei, type Hex } from 'viem';
import { ISSUE_VAULT, ZERO_ADDRESS, type VaultTag } from './constants.js';
import {
  decodeCompactPacket,
  encodeCompactCarrierSplitPacket,
  encodeCompactCashPacket,
  reconstructCompactPacketCall,
} from './compactPacket.js';
import {
  assertStrictEip55Address,
  broadcastSignedEscapePacket,
  executeEscapePlan,
  extractRecoveryShares,
  resolveEscapeClaimKey,
  type EscapeExecutionMode,
  type ExecuteEscapePlanInput,
} from './escape.js';
import { redactClaimSecretText } from './link.js';
import {
  ZERO_BYTES32,
  combineSharesToWotsMasterSeed,
  computePqSpendDigest,
  generateWotsKeypair,
  signWotsSpend,
  splitWotsMasterSeedToShares,
  verifyWotsSignature,
} from './pq.js';
import type { BaseCompatiblePublicClient } from './paymaster.js';

export interface CliIo {
  stdout?: (line: string) => void;
  stderr?: (line: string) => void;
  env?: Readonly<Record<string, string | undefined>>;
  cwd?: string;
  publicClient?: BaseCompatiblePublicClient;
  l1PublicClient?: BaseCompatiblePublicClient;
  fetchImpl?: typeof fetch;
  nowSeconds?: bigint;
}

const VALID_VAULTS = new Set<VaultTag>(['v33', 'v32', 'v3', 'v2']);

function scrubSensitiveOutput(raw: string): string {
  return redactClaimSecretText(raw)
    .replace(/\b0x[0-9a-fA-F]{64}\b/g, '[redacted-hex-secret]')
    .replace(/CS23[\s-]*[123][\s-]*(?:[0-9A-Za-z][\s-]*){56}/gi, '[redacted-share]');
}

function locateBundledEscapeHtml(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.resolve(here, '../escape/cryptoslip-escape.html'),
    path.resolve(here, '../../escape/cryptoslip-escape.html'),
    path.resolve(here, '../../../deploy/escape/cryptoslip-escape.html'),
  ];
  for (const candidate of candidates) {
    if (existsSync(candidate)) return candidate;
  }
  throw new Error('Bundled standalone escape HTML was not found in this package build.');
}

function stringifyJson(value: unknown): string {
  return JSON.stringify(
    value,
    (_k, v) => (typeof v === 'bigint' ? v.toString() : v),
    2,
  );
}

function printHelp(stdout: (line: string) => void): void {
  stdout(
    [
      'cryptoslip — Offline-capable recovery & standalone exit CLI (@cryptoslip/sdk)',
      '',
      'Usage:',
      '  npx @cryptoslip/sdk escape [options]',
      '  npx @cryptoslip/sdk sms-encode [options]',
      '  npx @cryptoslip/sdk sms-decode --packet <CS1...> [options]',
      '  npx @cryptoslip/sdk pq-keygen [--split-shares] [--extra-entropy <str>]',
      '  npx @cryptoslip/sdk pq-sign --pq-vault <0x...> --slot-id <n> --to <0x...> --amount <units> [options]',
      '  npx @cryptoslip/sdk pq-verify --pq-root <0x...> --pub-seed <0x...> --digest <0x...> --sig-json <json|path>',
      '',
      'Exit modes (default: dry-run signed calldata, no broadcast without --broadcast):',
      '  --link <url>            Slip URL or payload (or env CRYPTOSLIP_SLIP_LINK)',
      '  --to <0x...>            Destination wallet address on Base',
      '  --vault <v33|v32|v3|v2> Target protocol vault (inferred from --link if omitted)',
      '  --slip-id <id>          Numeric slip ID (inferred from --link if omitted)',
      '  --code <code>           12-character claim code (or env CRYPTOSLIP_CLAIM_CODE)',
      '  --salt <32-hex>         Optional 32-hex code salt if not in --link',
      '  --share <CS23-...>      Repeatable CS23 2-of-3 backup share (or --shares / env CRYPTOSLIP_RECOVERY_SHARES)',
      '  --claim-key <0x...>     Raw 32-byte claim or wallet key (prefer CRYPTOSLIP_CLAIM_KEY env)',
      '  --rpc <url>             Base JSON-RPC URL',
      '  --gas-key <0x...>       Base gas signer key for --broadcast (prefer CRYPTOSLIP_GAS_KEY env)',
      '  --paymaster             Use Circle USDC Paymaster v0.8 (ERC-4337)',
      '  --paymaster-key <0x...> USDC paymaster signer key (prefer CRYPTOSLIP_PAYMASTER_KEY env)',
      '  --carrier <0x...>       Carrier wallet address for empty-wallet single-tx split exit',
      '  --carrier-fee <units>   Optional atomic carrier split amount (>= asset minimum)',
      '  --carrier-bps <bps>     Carrier fee in basis points (1..10000) for compact sms-encode',
      '  --carrier-key <0x...>   Carrier Base gas signer key (prefer CRYPTOSLIP_CARRIER_KEY env)',
      '  --refund                Encode direct creator refundSlip(slipId) exit',
      '  --l1-force              Wrap calldata in Ethereum L1 OptimismPortal depositTransaction',
      '  --l1-rpc <url>          Ethereum L1 JSON-RPC URL',
      '  --l1-gas-key <0x...>    Ethereum L1 gas signer key (prefer CRYPTOSLIP_L1_GAS_KEY env)',
      '  --l1-gas-limit <gas>    Custom L1 depositTransaction gas limit (min 100000, default 350000)',
      '  --nonce <n>             Offline override for slip nonce',
      '  --amount <units>        Offline override for slip atomic amount (for carrier-split / pq-sign)',
      '  --asset <sym|0x...>     Offline override for asset (USDC|ETH|cbBTC|NARA)',
      '  --deadline <unix>             Permit expiration timestamp (unix seconds; default 0 for pq-sign)',
      '  --chain-id <id>               Target chain ID override (e.g. 8453 or 1)',
      '  --vault-address <0x...>       Explicit vault contract address override',
      '  --domain-version <2|3>        EIP-712 domain version override (default inferred)',
      '  --suppress-referrer           Omit ReferralConsent & block self-sponsored sender === recipient',
      '  --relayer <0x...>             Optional pinned relayer address (default 0x0 open)',
      '  --relayer-pinned              Pin packet/spend to relayer or carrier address',
      '  --packet <CS1...>             Compact SMS/LoRa CS1 packet string for sms-decode',
      '  --claim-signer <0x...>        Expected signer address when verifying decoded CS1 packet',
      '  --pq-vault <0x...>            CryptoSlipPQVaultV1 contract address',
      '  --pq-root <0x...>             32-byte WOTS+ public root commitment',
      '  --pub-seed <0x...>            32-byte WOTS+ public seed',
      '  --master-seed <0x...>         32-byte WOTS+ secret master seed (prefer --share or env)',
      '  --change-pq-root <0x...>      Fresh unused WOTS+ root for partial spend rollover',
      '  --relayer-fee <units>         Optional relayer fee atomic units for 0-ETH pq-sign exit',
      '  --digest <0x...>              32-byte WOTS+ spend digest for pq-verify',
      '  --sig-json <json|path>        67-element WOTS+ signature JSON array or file path',
      '  --split-shares                Output 3 CS23 threshold shares in pq-keygen',
      '  --show-seed                   Include raw masterSeed in pq-keygen output (offline cold use)',
      '  --extra-entropy <str>         Optional additional entropy string for pq-keygen',
      '  --tx-nonce <n>                Offline sender tx nonce for Air-Gap EIP-1559 signedRawTx',
      '  --max-fee-gwei <gwei>         Offline maxFeePerGas in gwei for signedRawTx',
      '  --priority-fee-gwei <gwei>    Offline maxPriorityFeePerGas in gwei for signedRawTx',
      '  --gas-limit <gas>             Custom gas limit for offline signedRawTx',
      '  --packet-out <path>           Write SignedEscapePacketV1 JSON (zero private keys) for transfer',
      '  --broadcast-signed <path|json> Broadcast an offline-signed packet on an online device',
      '  --dry-run                     Validate without broadcasting (safe with --broadcast-signed)',
      '  --broadcast                   Actually submit the signed transaction on-chain',
      '  --json                        Emit structured JSON result',
      '  --html [outPath]              Export standalone zero-dependency cryptoslip-escape.html',
      '  -h, --help                    Show help',
    ].join('\n'),
  );
}

interface ParsedEscapeCliOptions {
  help: boolean;
  subcommand: string | null;
  flags: Record<string, string | boolean>;
  shares: string[];
}

export function parseEscapeCliArgs(argv: readonly string[]): ParsedEscapeCliOptions {
  const args = [...argv];
  let subcommand: string | null = null;
  const flags: Record<string, string | boolean> = {};
  const shares: string[] = [];

  for (let i = 0; i < args.length; i++) {
    const token = args[i] ?? '';
    if (token === '-h' || token === '--help') {
      return { help: true, subcommand, flags, shares };
    }
    if (!token.startsWith('--') && !subcommand) {
      subcommand = token;
      continue;
    }
    if (!token.startsWith('--')) {
      throw new Error(`Unexpected positional argument: ${token}`);
    }
    const eqIdx = token.indexOf('=');
    const key = eqIdx >= 0 ? token.slice(2, eqIdx) : token.slice(2);
    const inlineVal = eqIdx >= 0 ? token.slice(eqIdx + 1) : undefined;

    if (
      key === 'paymaster' ||
      key === 'refund' ||
      key === 'l1-force' ||
      key === 'suppress-referrer' ||
      key === 'relayer-pinned' ||
      key === 'split-shares' ||
      key === 'show-seed' ||
      key === 'dry-run' ||
      key === 'broadcast' ||
      key === 'json'
    ) {
      flags[key] = inlineVal === undefined ? true : inlineVal !== 'false';
      continue;
    }

    if (key === 'html') {
      if (inlineVal !== undefined) {
        flags.html = inlineVal || 'cryptoslip-escape.html';
      } else {
        const next = args[i + 1];
        if (next && !next.startsWith('--')) {
          flags.html = next;
          i++;
        } else {
          flags.html = 'cryptoslip-escape.html';
        }
      }
      continue;
    }

    const next = inlineVal ?? args[i + 1];
    if (next === undefined || (inlineVal === undefined && next.startsWith('--'))) {
      throw new Error(`Option --${key} requires a value.`);
    }
    if (inlineVal === undefined) i++;

    if (key === 'share') {
      shares.push(next);
    } else if (key === 'shares') {
      for (const piece of next.split(/[\r\n,]+/).map((s) => s.trim()).filter(Boolean)) {
        shares.push(piece);
      }
    } else {
      flags[key] = next;
    }
  }

  return { help: false, subcommand, flags, shares };
}

function strFlag(flags: Record<string, string | boolean>, name: string): string | undefined {
  const v = flags[name];
  return typeof v === 'string' && v.trim().length > 0 ? v.trim() : undefined;
}

function boolFlag(flags: Record<string, string | boolean>, name: string): boolean {
  return flags[name] === true;
}

export async function runCli(argv: readonly string[], io: CliIo = {}): Promise<number> {
  const stdout = io.stdout ?? ((line: string) => console.log(line));
  const stderr = io.stderr ?? ((line: string) => console.error(line));
  const env = io.env ?? process.env;
  const cwd = io.cwd ?? process.cwd();

  try {
    const parsed = parseEscapeCliArgs(argv);
    if (parsed.help || argv.length === 0) {
      printHelp(stdout);
      return 0;
    }

    const sub = parsed.subcommand ?? 'escape';
    const rawDomainVer = strFlag(parsed.flags, 'domain-version');
    if (rawDomainVer && rawDomainVer !== '2' && rawDomainVer !== '3') {
      throw new Error(`Invalid domain version "${rawDomainVer}". Expected 2 or 3.`);
    }
    const domainVer = rawDomainVer as '2' | '3' | undefined;
    const rawChainId = strFlag(parsed.flags, 'chain-id');
    const chainIdNum = rawChainId ? Number(rawChainId) : undefined;
    const envShares = (env.CRYPTOSLIP_RECOVERY_SHARES ?? '')
      .split(/[\r\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    const cliShares = parsed.shares.length > 0 ? parsed.shares : envShares;

    if (sub === 'sms-encode') {
      const resolved = await resolveEscapeClaimKey({
        link: strFlag(parsed.flags, 'link') ?? env.CRYPTOSLIP_SLIP_LINK,
        code: strFlag(parsed.flags, 'code') ?? env.CRYPTOSLIP_CLAIM_CODE,
        codeSalt: strFlag(parsed.flags, 'salt'),
        shares: cliShares.length > 0 ? cliShares : undefined,
        claimKey: (strFlag(parsed.flags, 'claim-key') ?? env.CRYPTOSLIP_CLAIM_KEY) as Hex | undefined,
      });
      const slipIdRaw = strFlag(parsed.flags, 'slip-id') ?? resolved.parsedLink?.id;
      if (!slipIdRaw) {
        throw new Error('Provide --slip-id or a slip --link to encode a compact SMS/LoRa packet.');
      }
      const rawVaultSms = strFlag(parsed.flags, 'vault') ?? resolved.parsedLink?.vault ?? ISSUE_VAULT;
      if (!VALID_VAULTS.has(rawVaultSms as VaultTag)) {
        throw new Error(`Invalid vault "${rawVaultSms}". Expected v33, v32, v3, or v2.`);
      }
      const recipientRaw = strFlag(parsed.flags, 'to');
      if (!recipientRaw) {
        throw new Error('Destination --to <0x...> address is required for sms-encode.');
      }
      const recipient = assertStrictEip55Address(recipientRaw);
      const nonce = BigInt(strFlag(parsed.flags, 'nonce') ?? '0');
      const nowSec = io.nowSeconds ?? BigInt(Math.floor(Date.now() / 1000));
      const deadline = BigInt(strFlag(parsed.flags, 'deadline') ?? String(nowSec + 3600n));
      const vaultAddrRaw = strFlag(parsed.flags, 'vault-address');
      const vaultAddr = vaultAddrRaw ? assertStrictEip55Address(vaultAddrRaw) : undefined;
      const carrierRaw = strFlag(parsed.flags, 'carrier');

      const encoded = carrierRaw
        ? await encodeCompactCarrierSplitPacket({
            slipId: BigInt(slipIdRaw),
            recipient,
            carrierAddress: assertStrictEip55Address(carrierRaw),
            slipAmount: BigInt(
              strFlag(parsed.flags, 'amount') ??
                (() => {
                  throw new Error('--amount <atomic-units> is required for carrier-split sms-encode.');
                })(),
            ),
            ...(strFlag(parsed.flags, 'carrier-bps')
              ? {
                  feeFormat: 'bps' as const,
                  carrierFeeBps: Number(strFlag(parsed.flags, 'carrier-bps')),
                }
              : {
                  feeFormat: 'exact' as const,
                  carrierFee: BigInt(
                    strFlag(parsed.flags, 'carrier-fee') ??
                      (() => {
                        throw new Error('Provide --carrier-bps or --carrier-fee for carrier-split.');
                      })(),
                  ),
                }),
            nonce,
            deadline,
            claimSigner: resolved.privateKey,
            relayerPinned: boolFlag(parsed.flags, 'relayer-pinned'),
            vault: rawVaultSms as VaultTag,
            vaultAddress: vaultAddr,
            domainVersion: domainVer,
            chainId: chainIdNum,
            assetOrAddress: strFlag(parsed.flags, 'asset'),
          })
        : await encodeCompactCashPacket({
            slipId: BigInt(slipIdRaw),
            recipient,
            nonce,
            deadline,
            claimSigner: resolved.privateKey,
            relayer: strFlag(parsed.flags, 'relayer')
              ? assertStrictEip55Address(strFlag(parsed.flags, 'relayer')!)
              : ZERO_ADDRESS,
            relayerPinned: boolFlag(parsed.flags, 'relayer-pinned'),
            vault: rawVaultSms as VaultTag,
            vaultAddress: vaultAddr,
            domainVersion: domainVer,
            chainId: chainIdNum,
          });

      if (boolFlag(parsed.flags, 'json')) {
        stdout(
          stringifyJson({
            packet: encoded.text,
            lengthChars: encoded.lengthChars,
            lengthBytes: encoded.lengthBytes,
            mode: encoded.mode,
            vault: encoded.vault,
            slipId: encoded.slipId,
            recipient: encoded.recipient,
            deadline: encoded.deadline,
            digest: encoded.digest,
            paymentAmount: encoded.paymentAmount,
            carrierFee: encoded.carrierFee,
          }),
        );
      } else {
        stdout(encoded.text);
      }
      return 0;
    }

    if (sub === 'sms-decode') {
      const packetRaw = strFlag(parsed.flags, 'packet') ?? env.CRYPTOSLIP_COMPACT_PACKET;
      if (!packetRaw) {
        throw new Error('Provide --packet <CS1...> (or CRYPTOSLIP_COMPACT_PACKET).');
      }
      const decoded = decodeCompactPacket(packetRaw);
      const nonceRaw = strFlag(parsed.flags, 'nonce');
      const carrierRaw = strFlag(parsed.flags, 'carrier');
      const relayerRaw = strFlag(parsed.flags, 'relayer');
      const vaultAddrRaw = strFlag(parsed.flags, 'vault-address');
      const claimSignerRaw = strFlag(parsed.flags, 'claim-signer');

      const reconstructed =
        nonceRaw !== undefined
          ? await reconstructCompactPacketCall(decoded, {
              slipNonce: BigInt(nonceRaw),
              slipAmount: strFlag(parsed.flags, 'amount')
                ? BigInt(strFlag(parsed.flags, 'amount')!)
                : undefined,
              carrierAddress: carrierRaw ? assertStrictEip55Address(carrierRaw) : undefined,
              relayer: relayerRaw ? assertStrictEip55Address(relayerRaw) : undefined,
              vaultAddress: vaultAddrRaw ? assertStrictEip55Address(vaultAddrRaw) : undefined,
              domainVersion: domainVer,
              chainId: chainIdNum,
              expectedClaimSigner: claimSignerRaw
                ? assertStrictEip55Address(claimSignerRaw)
                : undefined,
            })
          : undefined;

      if (boolFlag(parsed.flags, 'json')) {
        stdout(stringifyJson({ decoded, ...(reconstructed ? { reconstructed } : {}) }));
      } else {
        stdout(
          [
            `Packet mode: ${decoded.mode} | Vault: ${decoded.vault} | Slip ID: ${decoded.slipId}`,
            `Recipient: ${decoded.recipient} | Deadline: ${decoded.deadline}`,
            reconstructed ? `Function: ${reconstructed.functionName} | Target: ${reconstructed.to}` : null,
            reconstructed ? `Calldata: ${reconstructed.calldata}` : null,
          ]
            .filter((line): line is string => Boolean(line))
            .join('\n'),
        );
      }
      return 0;
    }

    if (sub === 'pq-keygen') {
      const extraEntropy = strFlag(parsed.flags, 'extra-entropy');
      const kp = generateWotsKeypair({
        masterSeed: (strFlag(parsed.flags, 'master-seed') ??
          env.CRYPTOSLIP_PQ_MASTER_SEED) as Hex | undefined,
        pubSeed: (strFlag(parsed.flags, 'pub-seed') ?? env.CRYPTOSLIP_PQ_PUB_SEED) as
          | Hex
          | undefined,
        extraEntropy,
      });
      const sharesOut = boolFlag(parsed.flags, 'split-shares')
        ? splitWotsMasterSeedToShares(kp.masterSeed, extraEntropy)
        : undefined;
      const showSeed = boolFlag(parsed.flags, 'show-seed');
      if (boolFlag(parsed.flags, 'json')) {
        stdout(
          stringifyJson({
            scheme: kp.scheme,
            pqRoot: kp.pqRoot,
            pubSeed: kp.pubSeed,
            ...(sharesOut ? { shares: sharesOut } : {}),
            ...(showSeed ? { masterSeed: kp.masterSeed } : {}),
          }),
        );
      } else {
        const lines = [
          `Scheme: ${kp.scheme}`,
          `pqRoot: ${kp.pqRoot}`,
          `pubSeed: ${kp.pubSeed}`,
          ...(sharesOut ? sharesOut.map((s, idx) => `Share ${idx + 1}: ${s}`) : []),
          ...(showSeed ? [`masterSeed: ${kp.masterSeed}`] : []),
        ];
        stdout(lines.join('\n'));
      }
      return 0;
    }

    if (sub === 'pq-sign') {
      let masterSeed = (strFlag(parsed.flags, 'master-seed') ??
        env.CRYPTOSLIP_PQ_MASTER_SEED) as Hex | undefined;
      if (!masterSeed && cliShares.length > 0) {
        const flattened = cliShares.flatMap((entry) => {
          const ext = extractRecoveryShares(entry);
          return ext.length > 0 ? ext : [entry];
        });
        masterSeed = combineSharesToWotsMasterSeed(flattened);
      }
      if (!masterSeed) {
        throw new Error('Provide --master-seed or at least two --share CS23 backup shares.');
      }
      const pubSeed = (strFlag(parsed.flags, 'pub-seed') ?? env.CRYPTOSLIP_PQ_PUB_SEED) as
        | Hex
        | undefined;
      if (!pubSeed) {
        throw new Error('Provide --pub-seed <0x...> for WOTS+ signing.');
      }
      const pqVaultRaw = strFlag(parsed.flags, 'pq-vault') ?? env.CRYPTOSLIP_PQ_VAULT_ADDRESS;
      const slotIdRaw = strFlag(parsed.flags, 'slot-id');
      const toRaw = strFlag(parsed.flags, 'to');
      const amountRaw = strFlag(parsed.flags, 'amount');
      if (!pqVaultRaw || !slotIdRaw || !toRaw || !amountRaw) {
        throw new Error('pq-sign requires --pq-vault, --slot-id, --to, and --amount.');
      }
      const relayerRaw = strFlag(parsed.flags, 'relayer');
      const signed = signWotsSpend(
        { masterSeed, pubSeed },
        {
          vaultAddress: assertStrictEip55Address(pqVaultRaw),
          slotId: BigInt(slotIdRaw),
          recipient: assertStrictEip55Address(toRaw),
          payoutAmount: BigInt(amountRaw),
          changePqRoot: (strFlag(parsed.flags, 'change-pq-root') ?? ZERO_BYTES32) as Hex,
          relayer: relayerRaw ? assertStrictEip55Address(relayerRaw) : ZERO_ADDRESS,
          relayerFee: BigInt(strFlag(parsed.flags, 'relayer-fee') ?? '0'),
          deadline: BigInt(strFlag(parsed.flags, 'deadline') ?? '0'),
          chainId: chainIdNum,
        },
      );
      if (boolFlag(parsed.flags, 'json')) {
        stdout(stringifyJson(signed));
      } else {
        stdout(
          [
            `Target CryptoSlipPQVaultV1: ${signed.to} (chain ${signed.chainId})`,
            `pqRoot: ${signed.pqRoot}`,
            `spendDigest: ${signed.spendDigest}`,
            `calldata (${signed.calldata.length} chars): ${signed.calldata}`,
          ].join('\n'),
        );
      }
      return 0;
    }

    if (sub === 'pq-verify') {
      const pqRoot = strFlag(parsed.flags, 'pq-root') as Hex | undefined;
      const pubSeed = strFlag(parsed.flags, 'pub-seed') as Hex | undefined;
      const sigArg = strFlag(parsed.flags, 'sig-json');
      if (!pqRoot || !pubSeed || !sigArg) {
        throw new Error('pq-verify requires --pq-root, --pub-seed, and --sig-json.');
      }
      const rawSigText = sigArg.trim().startsWith('[')
        ? sigArg
        : readFileSync(path.resolve(cwd, sigArg), 'utf8');
      const parsedSig = JSON.parse(rawSigText) as unknown;
      if (!Array.isArray(parsedSig)) {
        throw new Error('--sig-json must parse to a JSON array of 67 hex hashes.');
      }

      let digest = strFlag(parsed.flags, 'digest') as Hex | undefined;
      if (!digest) {
        const pqVaultRaw = strFlag(parsed.flags, 'pq-vault');
        const slotIdRaw = strFlag(parsed.flags, 'slot-id');
        const toRaw = strFlag(parsed.flags, 'to');
        const amountRaw = strFlag(parsed.flags, 'amount');
        if (!pqVaultRaw || !slotIdRaw || !toRaw || !amountRaw) {
          throw new Error(
            'pq-verify requires --digest <0x...> OR (--pq-vault, --slot-id, --to, --amount).',
          );
        }
        const relayerRaw = strFlag(parsed.flags, 'relayer');
        digest = computePqSpendDigest({
          vaultAddress: assertStrictEip55Address(pqVaultRaw),
          slotId: BigInt(slotIdRaw),
          recipient: assertStrictEip55Address(toRaw),
          payoutAmount: BigInt(amountRaw),
          changePqRoot: (strFlag(parsed.flags, 'change-pq-root') ?? ZERO_BYTES32) as Hex,
          relayer: relayerRaw ? assertStrictEip55Address(relayerRaw) : ZERO_ADDRESS,
          relayerFee: BigInt(strFlag(parsed.flags, 'relayer-fee') ?? '0'),
          deadline: BigInt(strFlag(parsed.flags, 'deadline') ?? '0'),
          chainId: chainIdNum,
        });
      }

      const valid = verifyWotsSignature(pubSeed, digest, parsedSig as string[], pqRoot);
      if (!valid) {
        throw new Error('Invalid WOTS+ signature.');
      }
      if (boolFlag(parsed.flags, 'json')) {
        stdout(stringifyJson({ valid: true, pqRoot }));
      } else {
        stdout(`Valid WOTS+ signature for ${pqRoot}`);
      }
      return 0;
    }

    if (sub !== 'escape') {
      throw new Error(
        `Unknown command "${sub}". Supported commands: escape, sms-encode, sms-decode, pq-keygen, pq-sign, pq-verify`,
      );
    }

    const broadcastSignedArg = strFlag(parsed.flags, 'broadcast-signed');
    if (broadcastSignedArg) {
      const rawPacketText = broadcastSignedArg.trim().startsWith('{')
        ? broadcastSignedArg
        : readFileSync(path.resolve(cwd, broadcastSignedArg), 'utf8');
      const res = await broadcastSignedEscapePacket({
        packet: rawPacketText,
        rpcUrl: strFlag(parsed.flags, 'rpc') ?? strFlag(parsed.flags, 'l1-rpc'),
        gasKey: (strFlag(parsed.flags, 'gas-key') ?? env.CRYPTOSLIP_GAS_KEY) as Hex | undefined,
        fetchImpl: io.fetchImpl,
        dryRun: boolFlag(parsed.flags, 'dry-run'),
      });
      if (boolFlag(parsed.flags, 'json')) {
        stdout(JSON.stringify(res, null, 2));
      } else {
        stdout(
          res.dryRun
            ? `DRY-RUN packet valid for chain ${res.chainId} -> ${res.to} (slip #${res.slipId}, signedRawTx=${res.hasSignedRawTx})`
            : `Broadcast signed packet tx hash: ${res.txHash}`,
        );
      }
      return 0;
    }

    const htmlOut = strFlag(parsed.flags, 'html');
    const hasEscapeTarget = Boolean(
      strFlag(parsed.flags, 'link') ??
        env.CRYPTOSLIP_SLIP_LINK ??
        strFlag(parsed.flags, 'slip-id'),
    );

    if (htmlOut) {
      const srcHtml = locateBundledEscapeHtml();
      const contents = readFileSync(srcHtml, 'utf8');
      const targetPath = path.resolve(cwd, htmlOut);
      mkdirSync(path.dirname(targetPath), { recursive: true });
      writeFileSync(targetPath, contents, { encoding: 'utf8' });
      const sha256 = createHash('sha256').update(contents, 'utf8').digest('hex');
      if (!hasEscapeTarget) {
        if (boolFlag(parsed.flags, 'json')) {
          stdout(JSON.stringify({ ok: true, htmlOut: targetPath, sha256 }));
        } else {
          stdout(`Wrote standalone offline exit tool to ${targetPath} (sha256: ${sha256})`);
        }
        return 0;
      }
    }

    const rawVault = strFlag(parsed.flags, 'vault');
    if (rawVault && !VALID_VAULTS.has(rawVault as VaultTag)) {
      throw new Error(`Invalid vault "${rawVault}". Expected v33, v32, v3, or v2.`);
    }

    let mode: EscapeExecutionMode = 'direct';
    if (boolFlag(parsed.flags, 'refund')) mode = 'refund';
    else if (boolFlag(parsed.flags, 'l1-force')) mode = 'l1-force';
    else if (boolFlag(parsed.flags, 'paymaster')) mode = 'paymaster';
    else if (strFlag(parsed.flags, 'carrier')) mode = 'carrier-split';

    const shares = cliShares;
    const maxFeeGwei = strFlag(parsed.flags, 'max-fee-gwei');
    const prioFeeGwei = strFlag(parsed.flags, 'priority-fee-gwei');

    const planInput: ExecuteEscapePlanInput = {
      mode,
      link: strFlag(parsed.flags, 'link') ?? env.CRYPTOSLIP_SLIP_LINK,
      vault: rawVault as VaultTag | undefined,
      vaultAddress: strFlag(parsed.flags, 'vault-address'),
      chainId: rawChainId ? Number(rawChainId) : undefined,
      domainVersion: rawDomainVer as '2' | '3' | undefined,
      slipId: strFlag(parsed.flags, 'slip-id'),
      recipient: strFlag(parsed.flags, 'to'),
      code: strFlag(parsed.flags, 'code') ?? env.CRYPTOSLIP_CLAIM_CODE,
      codeSalt: strFlag(parsed.flags, 'salt'),
      shares: shares.length > 0 ? shares : undefined,
      claimKey: (strFlag(parsed.flags, 'claim-key') ?? env.CRYPTOSLIP_CLAIM_KEY) as Hex | undefined,
      suppressReferrer: boolFlag(parsed.flags, 'suppress-referrer'),
      txNonce: strFlag(parsed.flags, 'tx-nonce'),
      maxFeePerGas: maxFeeGwei ? parseGwei(maxFeeGwei) : undefined,
      maxPriorityFeePerGas: prioFeeGwei ? parseGwei(prioFeeGwei) : undefined,
      gasLimit: strFlag(parsed.flags, 'gas-limit'),
      rpcUrl: strFlag(parsed.flags, 'rpc'),
      gasKey: (strFlag(parsed.flags, 'gas-key') ?? env.CRYPTOSLIP_GAS_KEY) as Hex | undefined,
      paymasterKey: (strFlag(parsed.flags, 'paymaster-key') ?? env.CRYPTOSLIP_PAYMASTER_KEY) as
        | Hex
        | undefined,
      carrier: strFlag(parsed.flags, 'carrier'),
      carrierFee: strFlag(parsed.flags, 'carrier-fee'),
      carrierKey: (strFlag(parsed.flags, 'carrier-key') ?? env.CRYPTOSLIP_CARRIER_KEY) as
        | Hex
        | undefined,
      l1RpcUrl: strFlag(parsed.flags, 'l1-rpc'),
      l1GasKey: (strFlag(parsed.flags, 'l1-gas-key') ?? env.CRYPTOSLIP_L1_GAS_KEY) as
        | Hex
        | undefined,
      l1GasLimit: strFlag(parsed.flags, 'l1-gas-limit'),
      slipNonce: strFlag(parsed.flags, 'nonce'),
      slipAmount: strFlag(parsed.flags, 'amount'),
      slipAsset: strFlag(parsed.flags, 'asset'),
      deadline: strFlag(parsed.flags, 'deadline'),
      broadcast: boolFlag(parsed.flags, 'dry-run') ? false : boolFlag(parsed.flags, 'broadcast'),
      publicClient: io.publicClient,
      l1PublicClient: io.l1PublicClient,
      nowSeconds: io.nowSeconds,
    };

    const result = await executeEscapePlan(planInput);
    const packetOut = strFlag(parsed.flags, 'packet-out');
    if (packetOut) {
      const targetPacketPath = path.resolve(cwd, packetOut);
      mkdirSync(path.dirname(targetPacketPath), { recursive: true });
      writeFileSync(targetPacketPath, `${JSON.stringify(result.packet, null, 2)}\n`, {
        encoding: 'utf8',
      });
    }
    if (boolFlag(parsed.flags, 'json')) {
      stdout(JSON.stringify(result, null, 2));
    } else {
      const lines = [
        `Mode: ${result.mode} (${result.broadcast ? 'BROADCAST' : 'DRY-RUN — pass --broadcast to submit'})`,
        `Vault: ${result.vault} | Slip ID: ${result.slipId} | Chain ID: ${result.chainId}`,
        `Target: ${result.to}`,
        result.recipient ? `Recipient: ${result.recipient}` : null,
        result.carrier ? `Carrier: ${result.carrier} (carrier portion: ${result.carrierFee})` : null,
        `Deadline: ${result.deadline}`,
        `Calldata (${result.calldata.length} chars): ${result.calldata}`,
        result.txHash ? `Tx hash: ${result.txHash}` : null,
        result.userOpHash ? `UserOp hash: ${result.userOpHash}` : null,
      ].filter((line): line is string => Boolean(line));
      stdout(lines.join('\n'));
    }
    return 0;
  } catch (err) {
    const rawMsg = err instanceof Error ? err.message : String(err);
    stderr(`Error: ${scrubSensitiveOutput(rawMsg)}`);
    return 1;
  }
}

function isDirectEntryInvocation(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return pathToFileURL(realpathSync(entry)).href === import.meta.url;
  } catch {
    return pathToFileURL(path.resolve(entry)).href === import.meta.url;
  }
}

if (isDirectEntryInvocation()) {
  void runCli(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
