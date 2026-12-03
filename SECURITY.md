# Security Policy (`SECURITY.md`)

## Supported Packages & On-Chain Scope (`Base Mainnet 8453`)

| Component | Package / Contract | Status |
| :--- | :--- | :--- |
| **`@cryptoslip/sdk`** | [`packages/sdk`](packages/sdk) | Supported (`Node >= 22`, zero-DOM ESM) |
| **`@cryptoslip/mcp`** | [`packages/mcp`](packages/mcp) | Supported (`stdio` MCP server) |
| **`CryptoSlipVaultV32` (`v33`)** | [`0x3f80aa68Fb4834d6E119EE1cf932C14419Cf63EB`](https://basescan.org/address/0x3f80aa68Fb4834d6E119EE1cf932C14419Cf63EB#code) | Live on Base `8453` |
| **`CryptoSlipNFTV32` (`v33`)** | [`0x356a701DABDeabe61F7Fc79D730617CEcbd7B94f`](https://basescan.org/address/0x356a701DABDeabe61F7Fc79D730617CEcbd7B94f#code) | Live on Base `8453` |
| **`CryptoSlipTradeRouterV32` (`v33`)** | [`0x2069CA17D45d3421D28f15F20262575333CECF51`](https://basescan.org/address/0x2069CA17D45d3421D28f15F20262575333CECF51#code) | Live on Base `8453` |

## Reporting a Vulnerability

**Do NOT open a public GitHub issue or paste claim URLs in public channels for unpatched vulnerabilities.**

Report security issues privately via:
1. **Security Contact (`RFC 9116 /.well-known/security.txt`):** `security@naraprotocol.io` ([`https://slip.naraprotocol.io/.well-known/security.txt`](https://slip.naraprotocol.io/.well-known/security.txt)).
2. **GitHub Private Vulnerability Reporting:** Use **Security -> Report a vulnerability** on `NARAProtocol/cryptoslip-sdk`.

### Target Response SLA
- **Acknowledgment:** Within **72 hours** (`<= 24 hours` target for Critical/High).
- **Triage & Mitigation:** Verified Critical/High issues are prioritized immediately with coordinated release provenance (`npm publish --provenance`).

### Security Properties
- Claim keys (`_k<64hex>`), voice keys (`&vk=`), and seals travel exclusively inside `#` URL fragments and are scrubbed from tool output, domain errors, and logs.
- `BoundedAgentPolicy` enforces spend limits, sliding-window rate caps, destination safety, canonical Uniswap V4 `NARALiquidityHookV5` routing, and optional `CRYPTOSLIP_BENEFICIARY_ADDRESS` cold-destination pinning outside LLM context.
