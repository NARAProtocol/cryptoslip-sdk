// Setup for the default suite and for proofs of concept: no network.
//
// Four default tests used to call public Base RPC nodes, so the same commit could pass or fail with the state of the
// network. Those checks now live behind `npm run test:live`. To keep it that way, a test worker of the default suite
// cannot open a connection at all. A test that needs the chain mocks its client, or joins the live suite.
//
// Two layers:
// 1. Clear messages for the usual ways out: fetch (which viem and the SDK use), WebSocket, and the request functions
//    of node:http and node:https fail at once and say what to do.
// 2. The backstop: net.Socket.prototype.connect. Every TCP or pipe client in Node ends there (node:net, node:tls,
//    node:http2, the built-in fetch and WebSocket, and libraries such as ws or axios), so a way out that layer 1 does
//    not name is refused too.
// Not covered: UDP (node:dgram), a direct DNS query (node:dns), and a child process that a test starts.
import http from 'node:http';
import https from 'node:https';
import { syncBuiltinESMExports } from 'node:module';
import net from 'node:net';

if (process.env.SDK_LIVE_TESTS !== '1') {
  const HELP = 'Mock the client, or move the check to the live suite: npm run test:live.';
  const describeTarget = (input: unknown): string => {
    if (typeof input === 'string') return input;
    const candidate = input as { url?: unknown; href?: unknown; hostname?: unknown; host?: unknown } | null | undefined;
    if (candidate && typeof candidate.url === 'string') return candidate.url;
    if (candidate && typeof candidate.href === 'string') return candidate.href;
    if (candidate && typeof candidate.hostname === 'string') return candidate.hostname;
    if (candidate && typeof candidate.host === 'string') return candidate.host;
    return String(input);
  };
  const blockedFetch = async (input: unknown): Promise<never> => {
    throw new TypeError(`The default test suite must not use the network (request to ${describeTarget(input)}). ${HELP}`);
  };
  globalThis.fetch = blockedFetch as unknown as typeof fetch;

  const refuse = (name: string) => (input: unknown): never => {
    throw new Error(`The default test suite must not use the network (${name} to ${describeTarget(input)}). ${HELP}`);
  };
  class BlockedWebSocket {
    constructor(url: unknown) {
      refuse('WebSocket')(url);
    }
  }
  (globalThis as { WebSocket?: unknown }).WebSocket = BlockedWebSocket;

  http.request = refuse('http.request') as unknown as typeof http.request;
  http.get = refuse('http.get') as unknown as typeof http.get;
  https.request = refuse('https.request') as unknown as typeof https.request;
  https.get = refuse('https.get') as unknown as typeof https.get;
  // Named imports of the built-in modules (import { get } from 'node:https') see the replacements too.
  syncBuiltinESMExports();

  // The backstop. net.connect() hands over one array it has already normalised: [options, listener].
  const describeSocketTarget = (args: unknown[]): string => {
    const first = Array.isArray(args[0]) ? (args[0] as unknown[])[0] : args[0];
    if (typeof first === 'number' || (typeof first === 'string' && /^\d+$/.test(first))) {
      return `${typeof args[1] === 'string' ? args[1] : 'localhost'}:${first}`;
    }
    if (typeof first === 'string') return first;
    const options = (first ?? {}) as { path?: unknown; host?: unknown; port?: unknown };
    if (typeof options.path === 'string') return options.path;
    return `${typeof options.host === 'string' ? options.host : 'localhost'}:${String(options.port)}`;
  };
  net.Socket.prototype.connect = function blockedConnect(...args: unknown[]): never {
    throw new Error(
      `The default test suite must not use the network (socket to ${describeSocketTarget(args)}). ${HELP}`,
    );
  } as unknown as typeof net.Socket.prototype.connect;
}
