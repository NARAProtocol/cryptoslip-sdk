// The MCP default suite reads no live setting and cannot reach the network (finding F-OPS-202, run sdk-mcp-2026-11-22).
// vitest.setup.ts removes every CRYPTOSLIP_* variable, replaces fetch, WebSocket and the request functions of node:http
// and node:https, and refuses every socket connection (net.Socket.prototype.connect). These tests keep that true: if
// someone removes the setup file or its entry in vitest.config.ts, they fail (the first one fails whenever the runner's
// shell holds such a variable, which is exactly the dangerous case).
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import { describe, expect, it } from 'vitest';

describe('the MCP default suite is cut off from live settings and from the network', () => {
  it('sees no CRYPTOSLIP_* variable of the runner', () => {
    expect(Object.keys(process.env).filter((key) => key.startsWith('CRYPTOSLIP_'))).toEqual([]);
  });

  it('refuses fetch', async () => {
    await expect(fetch('https://example.invalid/')).rejects.toThrow(/must not use the network/);
  });

  it('refuses node:https requests', () => {
    expect(() => https.get('https://example.invalid/')).toThrow(/must not use the network/);
    expect(() => https.request('https://example.invalid/')).toThrow(/must not use the network/);
  });

  it('refuses a WebSocket', () => {
    const WebSocketCtor = (globalThis as unknown as { WebSocket: new (url: string) => unknown }).WebSocket;
    expect(() => new WebSocketCtor('wss://example.invalid/')).toThrow(/must not use the network \(WebSocket to wss/);
  });

  it('refuses every socket connection, which is where all other client libraries end', () => {
    expect(() => net.connect(443, 'example.invalid')).toThrow(/must not use the network \(socket to example\.invalid:443\)/);
    expect(() => new net.Socket().connect(8545, '127.0.0.1')).toThrow(/socket to 127\.0\.0\.1:8545/);
    expect(() => tls.connect(443, 'example.invalid')).toThrow(/must not use the network \(socket to/);
  });
});
