// The default suite cannot reach the network (finding F-OPS-202, run sdk-mcp-2026-11-22).
// vitest.setup.ts replaces fetch, WebSocket and the request functions of node:http and node:https, and refuses every
// socket connection (net.Socket.prototype.connect). These tests keep that true: if someone removes the setup file or
// its entry in vitest.config.ts, they fail.
// The live suite (vitest.live.config.ts) does not include this folder.
import http from 'node:http';
import http2 from 'node:http2';
import https from 'node:https';
import { get as namedHttpsGet } from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import { createPublicClient, http as viemHttp } from 'viem';
import { base } from 'viem/chains';
import { describe, expect, it } from 'vitest';

describe('the default suite cannot reach the network', () => {
  it('refuses fetch and says what to do instead', async () => {
    await expect(fetch('https://example.invalid/')).rejects.toThrow(/must not use the network.*test:live/);
  });

  it('refuses a viem http client, which is how a test would reach an RPC node', async () => {
    const client = createPublicClient({
      chain: base,
      transport: viemHttp('https://example.invalid/', { retryCount: 0 }),
    });
    await expect(client.getBlockNumber()).rejects.toThrow(/must not use the network/);
  });

  it('refuses node:http and node:https requests, also through a named import', () => {
    expect(() => http.get('http://example.invalid/')).toThrow(/must not use the network/);
    expect(() => http.request('http://example.invalid/')).toThrow(/must not use the network/);
    expect(() => https.get('https://example.invalid/')).toThrow(/must not use the network/);
    expect(() => https.request('https://example.invalid/')).toThrow(/must not use the network/);
    expect(() => namedHttpsGet('https://example.invalid/')).toThrow(/must not use the network/);
  });

  it('refuses a WebSocket', () => {
    const WebSocketCtor = (globalThis as unknown as { WebSocket: new (url: string) => unknown }).WebSocket;
    expect(() => new WebSocketCtor('wss://example.invalid/')).toThrow(/must not use the network \(WebSocket to wss/);
  });

  it('refuses every socket connection, which is where all other client libraries end', () => {
    // Plain TCP, in each calling form, to a far host and to this machine.
    expect(() => net.connect(443, 'example.invalid')).toThrow(/must not use the network \(socket to example\.invalid:443\)/);
    expect(() => net.createConnection({ host: 'example.invalid', port: 8545 })).toThrow(/socket to example\.invalid:8545/);
    expect(() => new net.Socket().connect(8545, '127.0.0.1')).toThrow(/socket to 127\.0\.0\.1:8545/);
    expect(() => net.connect(8545)).toThrow(/socket to localhost:8545/);
    // A local pipe.
    expect(() => net.connect('tmp-network-guard-pipe')).toThrow(/socket to tmp-network-guard-pipe/);
    // TLS and HTTP/2 open their sockets through the same function.
    expect(() => tls.connect(443, 'example.invalid')).toThrow(/must not use the network \(socket to/);
    expect(() => http2.connect('https://example.invalid')).toThrow(/must not use the network \(socket to/);
    expect(() => http2.connect('http://example.invalid')).toThrow(/must not use the network \(socket to/);
  });
});
