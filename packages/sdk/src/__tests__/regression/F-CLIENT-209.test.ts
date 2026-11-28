// PoC for F-CLIENT-209 (run sdk-mcp-2026-11-22). Runs from packages/sdk/src/__tests__/_poc/ (poc_run copies it there).
// Claim: redactSecretsFromToolOutput (policy.ts:535-545) and the relay leak marker containsLeakedSlipKeyMarker
// (paymaster.ts:922-924, reached through RelayGatewayClient.postRelay at paymaster.ts:1019) do not know the compact
// slip link form `#slip_<id>_<amt>_<v>&k=<43 base64url chars>` (or `&s=<32 chars>`), which link.ts:118 and
// expandCompactSlipHash (link.ts:392) do know.
// No network: the relay client gets a mock fetchFn. No real key: the claim key is generated at run time and never printed.
import { describe, expect, it } from 'vitest';
import { generatePrivateKey } from 'viem/accounts';
import { randomBytes } from 'node:crypto';
import { redactSecretsFromToolOutput } from '../../policy.js';
import { containsClaimKey, expandCompactSlipHash, hexToBase64Url } from '../../link.js';
import { RelayGatewayClient } from '../../paymaster.js';

describe('F-CLIENT-209 PoC', () => {
  it('F-CLIENT-209: a compact slip link claim key (&k= or &s=) is scrubbed from tool output and refused by the relay client', async () => {
    // A throwaway claim key (32 bytes) and a throwaway sealed prefix (24 bytes), made at run time.
    const claimKeyHex = generatePrivateKey();
    const kB64 = hexToBase64Url(claimKeyHex);
    const sB64 = hexToBase64Url(`0x${randomBytes(24).toString('hex')}`);
    const kLink = `https://slip.naraprotocol.io/#slip_12_5_3&k=${kB64}`;
    const sLink = `https://slip.naraprotocol.io/#slip_13_5_3&s=${sB64}`;

    // Preconditions: these are real compact links as the SDK itself reads them, and the SDK knows they hold a key.
    expect(kB64).toHaveLength(43);
    expect(sB64).toHaveLength(32);
    expect(expandCompactSlipHash(kLink)).toBe(`slip_12_5_open_v33_k${claimKeyHex.slice(2)}`);
    expect(expandCompactSlipHash(sLink).startsWith('slip_13_5_open_v33_s')).toBe(true);
    expect(containsClaimKey(kLink)).toBe(true);
    expect(containsClaimKey(sLink)).toBe(true);

    const mask = (text: string) =>
      text.split(kB64).join('<K43-CLAIM-KEY>').split(sB64).join('<S32-SEAL>');
    const problems: string[] = [];

    // 1) Tool output redaction: a result string, an Error, and a nested array (the shapes MCP tools return).
    const toolOutput = {
      message: `Slip ready: ${kLink}`,
      details: [`sealed copy: ${sLink}`],
      error: new Error(`claim failed for ${kLink}`),
    };
    const redacted = redactSecretsFromToolOutput(toolOutput);
    const redactedText = [
      redacted.message,
      ...redacted.details,
      (redacted.error as Error).message,
    ].join(' | ');
    if (redactedText.includes(kB64)) {
      problems.push(
        `redactSecretsFromToolOutput left the 43-char &k= claim key in the output: "${mask(redactedText)}"`,
      );
    }
    if (redactedText.includes(sB64)) {
      problems.push(
        `redactSecretsFromToolOutput left the 32-char &s= sealed prefix in the output: "${mask(redactedText)}"`,
      );
    }

    // 2) Relay leak marker: a relay body that carries a compact link must be refused before any fetch happens.
    for (const [label, link, secret] of [
      ['&k= claim key', kLink, kB64],
      ['&s= sealed prefix', sLink, sB64],
    ] as const) {
      const sentBodies: string[] = [];
      const client = new RelayGatewayClient({
        gatewayUrls: ['https://relay.example.test'],
        fetchFn: async (_input, init) => {
          sentBodies.push(String(init?.body ?? ''));
          return new Response(JSON.stringify({ ok: true, txHash: `0x${'ab'.repeat(32)}` }), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          });
        },
      });
      let refused = false;
      try {
        await client.postRelay('/relay', { note: `pay me back: ${link}` });
      } catch (err) {
        refused = /claim key/i.test((err as Error).message);
      }
      if (!refused || sentBodies.length > 0) {
        const leaked = sentBodies.some((b) => b.includes(secret));
        problems.push(
          `RelayGatewayClient.postRelay did not refuse a body with a compact ${label}: ` +
            `fetch calls=${sentBodies.length}, secret present in sent body=${leaked}, ` +
            `body="${mask(sentBodies[0] ?? '')}"`,
        );
      }
    }

    expect(problems, problems.join('\n')).toEqual([]);
  });
});
