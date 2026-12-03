# `@cryptoslip/mcp` — PocketSlip MCP Server for Autonomous Agents

Non-custodial Model Context Protocol (MCP) server for **CryptoSLIP Protocol V3.2** (`v33`: `0x3f80aa68Fb4834d6E119EE1cf932C14419Cf63EB`) on **Base Mainnet (`8453`)**.

Instead of handing an LLM standing authority over a master private key, hand it a bounded `$5.00 USDC` (`ETH`, `cbBTC`, or `NARA`) `#` Slip URL via `CRYPTOSLIP_URL`.

## Security Architecture

- **`V-01` `<1s` Boot Auto-Keep Rotation & `130B` Operator Referral Binding:** On startup (`bootAndRotate()`), if the slip is unrotated (`nonces == 0`), `PocketSlipVault` immediately executes an on-chain `Keep` (`0%` protocol fee), rotating `claimSigner` to a fresh local key persisted under POSIX `0600` (and Windows NTFS owner-only ACLs hardened once per process via `icacls`). When direct broadcast or funded Circle Paymaster execution is available, Boot Auto-Keep attaches a `130B` `AcceptPermit || ReferralConsent` signature binding `referrerOf[operatorAddress] = slip.creator` permanently on-chain, while preserving `SIG-02` (`newHolder === newClaimSigner`) on unfunded `$0` Edge Relay fallback. Subsequent slips loaded onto the same state file rotate smoothly and register in `trackedSlips`, triggering best-effort non-fatal `combineSlips({ paymentAmount: 0n })` consolidation once `>= 8` same-asset active slips accumulate.
- **`V-02` Multi-Process `BoundedAgentPolicy` Firewall & Beneficiary Pin:** Deterministically enforces `maxPerCallUsdMicro`, `maxSpendsPerMinute`, `maxDailyUsdMicro` (persisting rolling 24h `policySpends` inside `pocket-state.json` behind the mutex guard so concurrent MCP processes and restarts share one daily cap, coalesced atomically with pre-send `pendingMints`), optional `CRYPTOSLIP_BENEFICIARY_ADDRESS` cold-wallet pinning (`BENEFICIARY_LOCKED` on any foreign destination in reclaim or referral withdrawal), `assertSafeDestination` (blocking burn addresses, token contracts, vaults, routers, and known public test addresses), optional recipient/domain allowlists, `redactSecretsFromToolOutput` (including `#k=`/`?k=` hex parameters), and `100%` Uniswap V4 `NARALiquidityHookV5` (`0x07d8F2Dfd121B10dE3176DeAb6A8C0eaa2646aCC`) swap enforcement.
- **`V-03` Per-Slip Mutex & `$0.10` Remainder Guard:** Serializes concurrent tool calls via `SlipMutex` and prevents sub-minimum change reverts (`$0.10 USDC`, `100 sats` cbBTC, `0.000001` ETH/NARA).
- **`V-04` Circle `TokenPaymasterV08` Default:** Headless agent operations default to self-funded `USDC` network fees via Circle `TokenPaymasterV08` (`0x0578cFB241215b77442a541325d6A4E6dFE700Ec`) + `Simple7702Account` (`0xe6Cae83BdE06E4c305530e199D7217f42808555B`).
- **`V-05` Two-Slot Crash Journal & Stateless `Multicall3` Lineage Recovery:** Candidate keys during `keepSlip` and `splitAndPay` are journaled in a non-destructive `pendingTransition` slot before broadcast, surviving HTTP `502` drops and `SIGKILL` crashes cleanly. Passing `CRYPTOSLIP_OPERATOR_KEY` enables deterministic 1-round `Multicall3` chain recovery even in stateless containers (`CRYPTOSLIP_STATE_PATH=""`). Without an operator key, a stateless container has no place to keep a key: the server then refuses every step that cannot be undone (`KEY_PERSISTENCE_REQUIRED`) and sends nothing. See "Where the pocket's keys live" below.

## Quick Start

Install or invoke the exact Sigstore-verified version (`1.1.0`):

```bash
CRYPTOSLIP_URL="<YOUR_SLIP_URL>" npx @cryptoslip/mcp@1.1.0
```

### Claude Desktop / Claude Code / Cursor Configuration

```json
{
  "mcpServers": {
    "cryptoslip": {
      "command": "npx",
      "args": ["@cryptoslip/mcp@1.1.0"],
      "env": {
        "CRYPTOSLIP_URL": "<YOUR_SLIP_URL>",
        "CRYPTOSLIP_MAX_PER_CALL_USD": "0.50",
        "CRYPTOSLIP_MAX_DAILY_USD": "5.00",
        "CRYPTOSLIP_MAX_SPENDS_PER_MIN": "3"
      }
    }
  }
}
```

## Tools Exposed Over Stdio

| Tool | Access | Annotations | Purpose |
| :--- | :--- | :--- | :--- |
| `cryptoslip_status` | `[Read-only]` | `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: true` | Redacted slip balance, `activeSlipCount`, pinned `beneficiaryAddress`, active vault (`v33`), rotation status, policy caps, and `heldPayouts` (zero raw keys). |
| `cryptoslip_pay_human` | `[Writes on-chain]` | `readOnlyHint: false`, `destructiveHint: true`, `idempotentHint: false`, `openWorldHint: true` | Splits or creates a `#startapp=slip_...` link (or 12-char `scrypt` code) for X/Telegram/SMS human bounties (`No take-back` or revocable). Optional `idempotencyKey`; see "Payouts, retries and held links". |
| `cryptoslip_batch_payout` | `[Writes on-chain]` | `readOnlyHint: false`, `destructiveHint: true`, `idempotentHint: false`, `openWorldHint: true` | 1-tx `Multicall3` batch dispenser (`1..500` items) returning JSON or CSV `#` links with `bc_ea68lz8s` Builder Code. Optional `idempotencyKey`; see "Payouts, retries and held links". |
| `cryptoslip_pay_x402_or_merchant` | `[Writes on-chain]` | `readOnlyHint: false`, `destructiveHint: true`, `idempotentHint: false`, `openWorldHint: true` | Pays an HTTP `402` endpoint or merchant wallet via `splitAndPay` under `BoundedAgentPolicy` + `SlipMutex`. |
| `cryptoslip_verify_or_export_receipt` | `[Read-only]` | `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: true` | Verifies or exports a cryptographic `PaymentReceiptBundleV1` (`JSON`, `CSV`, or printable HTML). Exported CSV rows, printable HTML, and signed 64-hex `orderId`/`merchantLabel` fields keep their public hashes intact while unrelated secrets are still scrubbed. |
| `cryptoslip_reclaim_unclaimed` | `[Writes on-chain]` *(or `[Read-only]` on `scanOnly: true`)* | `readOnlyHint: false`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: true` | `0%`-fee `refundSlipDirect` recovery for unclaimed revocable (`cancelLockedUntil == 0`) DM slips, held payout slips included (found by claim signer), forwarding to pinned `CRYPTOSLIP_BENEFICIARY_ADDRESS` when set. |
| **`cryptoslip_withdraw_referrals`** | `[Writes on-chain]` | `readOnlyHint: false`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: true` | Claims `0.25%` (`50/50` share) lifetime `referralCredits` on Base Mainnet (pinned to `CRYPTOSLIP_BENEFICIARY_ADDRESS` when set). |
| `cryptoslip_create_claim_bounty` | `[Writes on-chain]` | `readOnlyHint: false`, `destructiveHint: true`, `idempotentHint: false`, `openWorldHint: true` | Creates a revocable claim bounty slip returning only a public `?slipId=<id>&vault=<v>` verification URL while keeping its `#` secret on local `0600` disk. |
| `cryptoslip_settle_claim_bounty` | `[Writes on-chain]` | `readOnlyHint: false`, `destructiveHint: true`, `idempotentHint: false`, `openWorldHint: true` | Settles a local claim bounty directly to a verified `0x` contributor address (`pay_address`), releases its private DM link (`release_link`), or reclaims at `0%` fee (`reclaim`). |
| `cryptoslip_compound_referrals` | `[Writes on-chain]` | `readOnlyHint: false`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: true` | Converts accumulated `0.25%` `referralCredits` directly into active tracked PocketSlip budget(s) at `0%` fee via `claimReferralAsSlip`. |

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `CRYPTOSLIP_URL` | *(required for PocketSlip)* | `#startapp=slip_...` pocket-funds URL; rotated on boot via `Keep` (`0%` fee, with `130B` operator referral binding when direct/paymaster execution is available). |
| `CRYPTOSLIP_PARTNER_SLIP` | *(unset)* | Optional `0.000001 NARA` (`1e12` on `v33`) partner connector URL; performs an idempotent non-fatal `referrerOf(operatorAddress)` check (`0` gas no-op if already set) and `130B` bind once per operator wallet. |
| `CRYPTOSLIP_OPERATOR_KEY` | *(auto-generated & persisted)* | Optional dedicated `0x...` operator recovery key enabling stateless container `Multicall3` lineage recovery when disk state is wiped. **Required** when no state file survives a restart (an empty `CRYPTOSLIP_STATE_PATH`, or a container without a mounted volume). |
| `CRYPTOSLIP_BENEFICIARY_ADDRESS` | *(unset)* | Optional pinned cold/beneficiary `0x...` destination address; when set, both `cryptoslip_reclaim_unclaimed` (`0%`-fee atomic/sequential forward) and `cryptoslip_withdraw_referrals` refuse any other `to` address with `BENEFICIARY_LOCKED`. |
| `CRYPTOSLIP_DISABLE_AUTO_CONSOLIDATE` | *(unset / false)* | Privacy toggle (`1` / `true`): skips automatic UTXO consolidation when `>= 8` same-asset slips accumulate. |
| `CRYPTOSLIP_STATE_PATH` | `~/.cryptoslip-mcp/pocket-state.json` | Local persistent state file (POSIX `0600` plus Windows NTFS `icacls` owner-only ACLs applied once per process) storing rotated local signer keys, `pendingTransition`, `pendingMints`, `pendingBounties`, `policySpends` (shared 24h cap), and `trackedSlips` across restarts. Empty or only spaces disables disk I/O. |
| `CRYPTOSLIP_RPC_URL` | `https://mainnet.base.org` | Base Mainnet (`8453`) JSON-RPC endpoint. |
| `CRYPTOSLIP_MAX_PER_CALL_USD` | `"0.50"` | Maximum USD-equivalent value allowed per single spend call. |
| `CRYPTOSLIP_MAX_DAILY_USD` | `"5.00"` | Maximum rolling 24-hour USD-equivalent spend limit (shared across processes via `policySpends`). |
| `CRYPTOSLIP_MAX_SPENDS_PER_MIN` | `"3"` | Sliding-window per-minute spend count limit. |
| `CRYPTOSLIP_ALLOWED_RECIPIENTS` | *(unset)* | Optional comma-separated `0x...` recipient allowlist. |
| `CRYPTOSLIP_ALLOWED_DOMAINS` | *(unset)* | Optional comma-separated HTTPS hostname allowlist for HTTP `402` endpoints. |

### Where the pocket's keys live

Read this before you run the server in a container or on a host that is thrown away.

- **With `CRYPTOSLIP_OPERATOR_KEY`:** every pocket key is derived from it. The state file is a convenience; if it is lost, the next start finds the pocket again on Base. Back the operator key up like any wallet key.
- **Without it:** the server makes an operator key at the first start and keeps it, and every rotated pocket key, in the state file. That file is then the only copy. Back it up.
- **The server asks one question before every step that cannot be undone** (the keep at boot, each split, a payout, a take-back, a referral withdrawal): will the key this step depends on survive a restart? The answer is yes with an operator key, or with a state file whose folder it can write to right now. Otherwise it answers `KEY_PERSISTENCE_REQUIRED`, names both remedies, and sends nothing. The slip is untouched: start again with one of the remedies. (A library user who passes their own `walletClient` is not asked for the steps that wallet signs and pays for; the split of a pocket payment is always asked, because its change key comes from the operator key.)
- **Containers.** In Docker, Kubernetes or Podman the default path in the home folder is lost when the container is replaced, so it does not count as a place that survives. Set `CRYPTOSLIP_OPERATOR_KEY`, or point `CRYPTOSLIP_STATE_PATH` at a mounted volume. The server cannot detect every throw-away host; on any of them, use the operator key.
- **A state file that exists but cannot be read** (cut short, not JSON, written by a later release) stops the server with `STATE_FILE_UNREADABLE` and its path. The file is never replaced, because it may hold the only copy of a key. Move it aside or repair it.
- **Two servers on one new state file:** the one that creates the file first wins, and the other one uses its operator key, payout journal, and 24-hour spend ledger (`policySpends`).

### Payouts, retries and held links

The claim key of a payout slip (`cryptoslip_pay_human`, `cryptoslip_batch_payout`) is random: it is not derived from the operator key, so nothing can rebuild it. An MCP client that times out or is cancelled throws the server's answer away, and a server can stop at any moment. So the payout tools work like this:

- **Before the first transaction is sent**, the key (or code and salt) of every slip of the payout is written atomically alongside `policySpends` to the state file, in `pendingMints`. It stays there, held, until the answer with the links has been handed to an open request, and then for 24 more hours, because an answer can still be lost on its way to the client. A payout whose file write fails sends nothing.
- **Held links.** A payout that failed after its send (`PAYOUT_INCOMPLETE`), whose request was cancelled, whose receipt did not show every slip (`unmatched` in the answer, or `PAYOUT_UNMATCHED`), or whose server stopped, stays held. `cryptoslip_status` shows `heldPayouts`: how many batches and slips, how old, the total per asset. It never shows a key, a code or a link.
- **Call again with the same arguments (or the same `idempotencyKey`).** The second call mints nothing and spends nothing. It looks on Base for the slips of the held payout by claim signer and returns their links with `replayed: true`. While the first payout's signed authorisation can still land (about an hour) and its slips are not on Base yet, it answers `PAYOUT_PENDING` with the time after which to call again. After that time, a slip that Base does not show is taken as never minted: it is listed in `notMinted` (batch), or the call goes ahead as a new payout. Its key is not deleted, in case the node was wrong or behind: it stays in the state file for 30 days, and `cryptoslip_status` counts it in `heldPayouts.notFoundSlips`.
- **`idempotencyKey`** (optional, 1 to 64 letters, digits, `.`, `_`, `:` and `-`): one key per intended payout. A payout whose answer was delivered is repeated (same links, nothing paid) only for the same key, for 24 hours; the same key with other arguments is refused with `IDEMPOTENCY_KEY_REUSED`. Without a key, the same arguments after a delivered answer are a second payout, as you would expect.
- **One payout at a time** per operator wallet: a second call waits for the first, so a retry that arrives while the first call is still minting gets the first call's links.
- **Progress.** A client that sends a progress token gets `notifications/progress` while a payout runs, so a client that resets its timeout on progress does not give up on a slow batch.
- **Taking back.** `cryptoslip_reclaim_unclaimed` also finds held revocable payout slips whose ids were never recorded, and takes them back (forwarding to `CRYPTOSLIP_BENEFICIARY_ADDRESS` at `0%` protocol fee when configured). A `No take-back` slip can never be taken back: its link is the only way to the money, which is why its key is kept.
- **No state file.** With `CRYPTOSLIP_STATE_PATH` empty (or the default path inside a container), the server refuses a `noTakeBack` payout with `KEY_PERSISTENCE_REQUIRED` and sends nothing, even with an operator key: a cancelled request would leave that slip's key nowhere. Revocable payouts still work; their held keys live in memory until the server stops.
- **The state file holds payout keys** while they are held, for 24 hours after delivery (with or without an `idempotencyKey`), and for 30 days after a scan did not find their slip. Keep it `0600` (NTFS owner-only on Windows) and back it up like the operator key.
- **Two processes on one state file:** each write acquires the mutex guard file beside it (`<state file>.lock`; one older than 30 seconds is taken over, with a line on stderr), merges `policySpends` and `trackedSlips`, and keeps payout journal entries the other process wrote. A write that waits about three seconds for the mutex guard in vain fails with `STATE_FILE_BUSY`; a payout then sends nothing.
- **Public hashes in tool answers and errors:** Tool results, tool errors (`SPLIT_CONFIRMATION_PENDING`, `PAYOUT_INCOMPLETE`, `PaymasterPendingError`, reverts, receipt timeouts), and startup stderr lines preserve the exact public `txHash`, `txHashes`, and `userOpHash` values returned by Base or the transport (and caller-supplied 64-hex order references) so you can look up or verify settlement on chain. Private keys, claim links, claim codes, and salts that the tool is not meant to hand out remain scrubbed even when standing next to a public hash.

## OpenClaw / Skill Manifest

See [`SKILL.md`](./SKILL.md) for the ready-to-drop skill manifest.
