// PoC for F-RELAY-204 (run sdk-mcp-2026-11-22). Runs from packages/sdk/src/__tests__/_poc/ (poc_run copies it there).
//
// Claim under test: the Express / Connect / Node `(req, res, next)` branch of withCryptoSlip
// (middleware.ts:1732-1738 at baseline 92a50e3) awaits nodeReqToWebRequest and verifyRequest with no catch.
//   - nodeReqToWebRequest (middleware.ts:1640-1656) builds `${proto}://${host}${path}` from the raw Host and
//     X-Forwarded-Proto headers and passes it to `new Request(...)`. A Host of "a b" is not a valid URL host,
//     so the Request constructor throws a TypeError.
//   - verifyRequest (middleware.ts:1246-1251) calls parsedPermitJson.slipIds.map(...) when kind is "combine",
//     without checking that slipIds is an array. The JSON parse at middleware.ts:971-984 is inside a try, but
//     this line is not inside any try.
// In both cases the adapter's promise rejects. Express 4 ignores the promise a middleware returns, so the
// rejection is unhandled, and Node 15 and later end the process on an unhandled rejection by default.
//
// The secure behaviour: for bad input the adapter's promise resolves, and the client gets a 4xx answer
// (or the error is handed to Express through next(err)).
// No network, no key: neither request reaches the chain or a relay.

import { describe, expect, it } from 'vitest';

import { X_SLIP_HEADER, withCryptoSlip, type TollboothPublicClient } from '../../middleware.js';

type CaseOutcome = {
  name: string;
  rejectedWith: string | null;
  statusSent: number | null;
  nextErr: unknown;
  nextCalled: boolean;
};

function fakeExpressRes() {
  const state: { status: number | null; headers: Record<string, string>; body: unknown } = {
    status: null,
    headers: {},
    body: undefined,
  };
  const res = {
    statusCode: 200,
    setHeader(name: string, value: string) {
      state.headers[name.toLowerCase()] = value;
      return res;
    },
    status(code: number) {
      state.status = code;
      res.statusCode = code;
      return res;
    },
    json(body: unknown) {
      state.body = body;
      return res;
    },
    end(chunk?: string) {
      if (state.status === null) state.status = res.statusCode;
      state.body = chunk;
      return res;
    },
  };
  return { res, state };
}

describe('F-RELAY-204 PoC', () => {
  it('F-RELAY-204: the Express-style tollbooth middleware answers a malformed request with a 4xx or next(err) and never rejects its promise', async () => {
    let chainCalls = 0;
    const publicClient: TollboothPublicClient = {
      readContract: async () => {
        chainCalls += 1;
        throw new Error('no chain read is expected in this PoC');
      },
      getBlock: async () => {
        chainCalls += 1;
        return { timestamp: 1_795_100_000n, number: 38_700_000n };
      },
      getTransactionReceipt: async () => {
        chainCalls += 1;
        throw new Error('no receipt read is expected in this PoC');
      },
    } as unknown as TollboothPublicClient;

    let fetchCalls = 0;
    const fetchFn = (async () => {
      fetchCalls += 1;
      throw new Error('no relay call is expected in this PoC');
    }) as unknown as typeof fetch;

    const middleware = withCryptoSlip({
      // A fixed public-style address, not a key.
      merchantAddress: '0x1111111111111111111111111111111111111111',
      asset: 'USDC',
      minNetAmount: 1_000_000n, // 1.00 USDC
      publicClient,
      relayUrls: ['https://relay.invalid'],
      fetchFn,
    });

    async function runCase(
      name: string,
      req: { method: string; url: string; originalUrl: string; headers: Record<string, string> },
    ): Promise<CaseOutcome> {
      const { res, state } = fakeExpressRes();
      let nextCalled = false;
      let nextErr: unknown = undefined;
      const next = (err?: unknown) => {
        nextCalled = true;
        nextErr = err;
      };
      let rejectedWith: string | null = null;
      try {
        await middleware(req, res, next);
      } catch (err) {
        rejectedWith = `${err instanceof Error ? err.constructor.name : typeof err}: ${
          err instanceof Error ? err.message : String(err)
        }`;
      }
      return { name, rejectedWith, statusSent: state.status, nextErr, nextCalled };
    }

    // Control: a well-formed request with no payment goes through the same adapter and gets 402.
    // This shows the fake req/res and the mocks work, so a failure below is about the bad input.
    const control = await runCase('control (no payment header)', {
      method: 'GET',
      url: '/paid',
      originalUrl: '/paid',
      headers: { host: 'shop.example' },
    });
    expect(control.rejectedWith, `control rejected: ${control.rejectedWith}`).toBeNull();
    expect(control.statusSent).toBe(402);

    // Case 1: X-Slip combine permit whose slipIds is a number (middleware.ts:1248 calls .map on it).
    const combineNumber = await runCase('X-Slip {"kind":"combine","slipIds":5}', {
      method: 'GET',
      url: '/paid',
      originalUrl: '/paid',
      headers: { host: 'shop.example', [X_SLIP_HEADER.toLowerCase()]: '{"kind":"combine","slipIds":5}' },
    });

    // Case 2: Host header "a b" (middleware.ts:1652 builds a URL from it).
    const badHost = await runCase('Host: "a b"', {
      method: 'GET',
      url: '/paid',
      originalUrl: '/paid',
      headers: { host: 'a b' },
    });

    const handledSafely = (o: CaseOutcome) =>
      o.rejectedWith === null &&
      ((o.statusSent !== null && o.statusSent >= 400 && o.statusSent < 500) ||
        (o.nextCalled && o.nextErr !== undefined));

    for (const o of [combineNumber, badHost]) {
      expect
        .soft(
          handledSafely(o),
          `${o.name}: expected a 4xx answer or next(err) with the adapter promise resolved, ` +
            `but the promise ${o.rejectedWith ? `REJECTED with ${o.rejectedWith}` : 'resolved'}; ` +
            `status sent = ${o.statusSent ?? 'none'}, next called = ${o.nextCalled}. ` +
            'Express 4 does not catch a rejected middleware promise, so Node ends the process.',
        )
        .toBe(true);
    }

    // Neither request needs the chain or a relay.
    expect(chainCalls).toBe(0);
    expect(fetchCalls).toBe(0);
  });
});
