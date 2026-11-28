// Setup for the default suite and for proofs of concept.
//
// 1. No live settings. PocketSlipVault fills every option a test leaves out from CRYPTOSLIP_* variables: the funding
//    link, the RPC URL, the operator key, the state path and the spending limits. Run in a shell that is set up for a
//    live agent, a test would then act on a real pocket. So every such variable is removed before any test runs.
// 2. No network. Every chain and relay in these tests is a mock; a test worker cannot open a connection at all.
//    Two layers, as in the SDK's setup file:
//    a. Clear messages for the usual ways out: fetch, WebSocket, and the request functions of node:http and node:https.
//    b. The backstop: net.Socket.prototype.connect. Every TCP or pipe client in Node ends there (node:net, node:tls,
//       node:http2, the built-in fetch and WebSocket, and libraries such as ws or axios).
//    Not covered: UDP (node:dgram), a direct DNS query (node:dns), and a child process that a test starts (the CLI
//    smoke test starts one, with an empty funding link and a state path in a temporary folder).
import http from 'node:http';
import https from 'node:https';
import { syncBuiltinESMExports } from 'node:module';
import net from 'node:net';

for (const key of Object.keys(process.env)) {
  if (key.startsWith('CRYPTOSLIP_')) delete process.env[key];
}

const HELP = 'Mock the client or the relay.';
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
  throw new TypeError(`The MCP test suite must not use the network (request to ${describeTarget(input)}). ${HELP}`);
};
globalThis.fetch = blockedFetch as unknown as typeof fetch;

const refuse = (name: string) => (input: unknown): never => {
  throw new Error(`The MCP test suite must not use the network (${name} to ${describeTarget(input)}). ${HELP}`);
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
  throw new Error(`The MCP test suite must not use the network (socket to ${describeSocketTarget(args)}). ${HELP}`);
} as unknown as typeof net.Socket.prototype.connect;
