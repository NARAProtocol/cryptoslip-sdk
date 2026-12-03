# CryptoSLIP TypeScript SDK (`@cryptoslip/sdk@1.1.0`) & PocketSlip MCP (`@cryptoslip/mcp@1.1.0`)

[![CI](https://github.com/NARAProtocol/cryptoslip-sdk/actions/workflows/ci.yml/badge.svg)](https://github.com/NARAProtocol/cryptoslip-sdk/actions/workflows/ci.yml)
[![npm @cryptoslip/sdk](https://img.shields.io/npm/v/@cryptoslip/sdk?label=%40cryptoslip%2Fsdk)](https://www.npmjs.com/package/@cryptoslip/sdk)
[![npm @cryptoslip/mcp](https://img.shields.io/npm/v/@cryptoslip/mcp?label=%40cryptoslip%2Fmcp)](https://www.npmjs.com/package/@cryptoslip/mcp)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Network: Base 8453](https://img.shields.io/badge/Base_Mainnet-8453-0052FF.svg)](https://basescan.org/address/0x3f80aa68Fb4834d6E119EE1cf932C14419Cf63EB#code)
[![NARAProtocol/cryptoslip-sdk MCP server](https://glama.ai/mcp/servers/NARAProtocol/cryptoslip-sdk/badges/score.svg)](https://glama.ai/mcp/servers/NARAProtocol/cryptoslip-sdk)

Official **Zero-DOM TypeScript SDK (`@cryptoslip/sdk`)** and **Bounded Agent MCP Server (`@cryptoslip/mcp`)** for **CryptoSLIP Protocol V3.2** on **Base Mainnet (`8453`)** — live at [https://slip.naraprotocol.io](https://slip.naraprotocol.io), ENS [https://cryptoslip.eth.limo](https://cryptoslip.eth.limo), and Telegram Mini App [@cryptoslip_bot/SLIP](https://t.me/cryptoslip_bot/SLIP).

---

## Packages

| Package | Path | Description |
| :--- | :--- | :--- |
| **`@cryptoslip/sdk`** | [`packages/sdk`](./packages/sdk) | 13 tree-shakeable zero-DOM subpaths (`Node >= 22`, Cloudflare Workers, Deno, Bun, Browsers): 1-tx `Multicall3` batch payouts (`1..500` items), zero-key `withCryptoSlip()` HTTP `402` Hono/Fetch/Express middleware + `verifyPartnerWebhookSignature()`, `0%` 1st `Keep in Slips` (`1:1` non-commingled slip privacy + `130B` operator referral consent), `deriveLinkPassphraseKeptKey()` KDF parity, sub-200ms `Multicall3` deterministic lineage scanner (`@cryptoslip/sdk/recovery`), Circle `TokenPaymasterV08` `USDC` network fee UserOps, VOPRF encrypted voice notes, verifiable EIP-712 receipts, and multi-process `BoundedAgentPolicy` spend firewall. |
| **`@cryptoslip/mcp`** | [`packages/mcp`](./packages/mcp) | `PocketSlip` Model Context Protocol (`stdio`) server (`@cryptoslip/mcp@1.1.0`, Sigstore OIDC provenance) & OpenClaw skill ([`skills/cryptoslip/SKILL.md`](./skills/cryptoslip/SKILL.md)). Exposes 10 annotated tools (`[Read-only]` vs `[Writes on-chain]`), `<1s` boot `Keep` rotation + `130B` operator/partner referral binding, local-secret claim bounties (`?slipId=`), `0%` referral compounding, multi-process rolling 24h `policySpends` persistence, `CRYPTOSLIP_BENEFICIARY_ADDRESS` cold-destination pinning, best-effort `>= 8` slip consolidation (opt-out via `CRYPTOSLIP_DISABLE_AUTO_CONSOLIDATE=1`), Windows NTFS ACL + POSIX `0600` key protection, and stateless container recovery via `CRYPTOSLIP_OPERATOR_KEY`. |

---

## Quick Install

```bash
# Standard SDK install
npm install @cryptoslip/sdk viem

# Run the pinned, Sigstore-verified PocketSlip MCP server
CRYPTOSLIP_URL="<YOUR_SLIP_URL>" npx @cryptoslip/mcp@1.1.0
```

---

## MCP Tools (10 Annotated Tools)

| Tool | Access | Summary |
| :--- | :--- | :--- |
| `cryptoslip_status` | `[Read-only]` | Redacted balance, `activeSlipCount`, `partnerReferrer`, pinned `beneficiaryAddress`, vault `v33`, policy caps, `openBountiesCount`, and `heldPayouts`. |
| `cryptoslip_verify_or_export_receipt` | `[Read-only]` | Verifies `PaymentReceiptBundleV1` on Base Mainnet or exports signed JSON/CSV/HTML receipt. |
| `cryptoslip_pay_human` | `[Writes on-chain]` | Mints/splits `#startapp=slip_...` payout link (or 12-char `scrypt` code) for DM delivery (`idempotencyKey` safe). |
| `cryptoslip_batch_payout` | `[Writes on-chain]` | Packs `1..500` payouts into 1 `Multicall3` Base tx (`bc_ea68lz8s`) returning JSON/CSV `#` links. |
| `cryptoslip_pay_x402_or_merchant` | `[Writes on-chain]` | Pays HTTP `402` endpoints or merchants via `splitAndPay` with `BoundedAgentPolicy` + `SlipMutex`. |
| `cryptoslip_reclaim_unclaimed` | `[Writes on-chain]` *(or `[Read-only]` on `scanOnly: true`)* | `0%`-fee `refundSlipDirect` recovery (+ atomic/sequential forward to `CRYPTOSLIP_BENEFICIARY_ADDRESS` when set). |
| `cryptoslip_withdraw_referrals` | `[Writes on-chain]` | Claims `0.25%` (`50/50`) lifetime `referralCredits` on Base Mainnet (pinned to `CRYPTOSLIP_BENEFICIARY_ADDRESS` when set). |
| `cryptoslip_create_claim_bounty` | `[Writes on-chain]` | Issues a revocable claim bounty slip and returns only a public `?slipId=<id>&vault=<v>` verification link (secret kept locally on `0600` disk). |
| `cryptoslip_settle_claim_bounty` | `[Writes on-chain]` | Pays a verified contributor `0x` address directly (`pay_address`), emits a DM link on request (`release_link`), or reclaims at `0%` fee (`reclaim`). |
| `cryptoslip_compound_referrals` | `[Writes on-chain]` | Converts `0.25%` `referralCredits` directly into active tracked PocketSlip budget(s) at `0%` fee (`claimReferralAsSlip`). |

---

## Canonical Base Mainnet (`8453`) Verified Contracts

| Contract | Address | Notes |
| :--- | :--- | :--- |
| **`CryptoSlipVaultV32` (`v33`)** | [`0x3f80aa68Fb4834d6E119EE1cf932C14419Cf63EB`](https://basescan.org/address/0x3f80aa68Fb4834d6E119EE1cf932C14419Cf63EB#code) | Active micro-minimum vault (`0.10 USDC`, `100 sats cbBTC`, `1e-6 ETH / NARA`) |
| **`CryptoSlipNFTV32` (`v33`)** | [`0x356a701DABDeabe61F7Fc79D730617CEcbd7B94f`](https://basescan.org/address/0x356a701DABDeabe61F7Fc79D730617CEcbd7B94f#code) | Synchronized 1-of-1 position NFT |
| **`CryptoSlipTradeRouterV32` (`v33`)** | [`0x2069CA17D45d3421D28f15F20262575333CECF51`](https://basescan.org/address/0x2069CA17D45d3421D28f15F20262575333CECF51#code) | Slip-to-slip & swap-and-pay router |
| **`NARALiquidityHookV5`** | [`0x07d8F2Dfd121B10dE3176DeAb6A8C0eaa2646aCC`](https://basescan.org/address/0x07d8F2Dfd121B10dE3176DeAb6A8C0eaa2646aCC#code) | Canonical Uniswap V4 Hook for `100%` of `NARA` swap legs |
| **Base Builder Code (`ERC-8021`)** | `bc_ea68lz8s` | Appended automatically as Schema 0 calldata suffix |

---

## Local Verification

```bash
cd packages/sdk && npm install && npm run typecheck && npm run lint && npm test && npm run build
cd ../mcp && npm install && npm run typecheck && npm run lint && npm test && npm run build
```

## Security & Disclosure

See [`SECURITY.md`](./SECURITY.md) and [`https://slip.naraprotocol.io/.well-known/security.txt`](https://slip.naraprotocol.io/.well-known/security.txt) (`security@naraprotocol.io`).

## License

[MIT](./LICENSE)
