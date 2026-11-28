// PoC for finding F-OPS-202 (run sdk-mcp-2026-11-22, docs/LAUNCH.md task 91).
//
// The secure behaviour: the default SDK test suite gives the same result on the same commit,
// whatever the network and the machine load are. A suite like that passes when
//   (1) every network request fails at once (network blocked), and
//   (2) the high-resolution clock runs slow, as on a busy machine
//       (each read of performance.now() is 60 ms after the previous read).
//
// How the PoC works: it starts a child vitest run of the default SDK test files that the record
// names (plus the third file that also calls live Base). The child uses the package's own
// vitest.config.ts, unchanged, and only adds one setup file that blocks fetch and slows the clock.
// No request leaves the machine: fetch is replaced before any test code runs.
// The test files are found through the package's own include and exclude rules, so a correction
// that moves live checks into a separate, explicitly run suite makes this PoC pass unchanged.
//
// It runs from packages/sdk/src/__tests__/_poc/ (poc_run copies it there).
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { expect, it } from 'vitest';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SDK_DIR = path.resolve(HERE, '../../..');

// The default-suite files that hold live-network or wall-clock checks at the baseline 92a50e3.
// They are vitest file filters (substrings), applied on top of the package's own include rules.
const FILTERS = ['core-parity', 'batch-and-paymaster', 'voice-receipts-middleware'];

const SETUP_SOURCE = `
// F-OPS-202 PoC setup: network blocked, slow clock.
const blockedFetch = async (input) => {
  const target = typeof input === 'string' ? input : (input && (input.url || input.href)) || String(input);
  throw new TypeError('F-OPS-202 PoC: network blocked, request refused: ' + target);
};
globalThis.fetch = blockedFetch;
const realNow = performance.now.bind(performance);
let lag = 0;
Object.defineProperty(performance, 'now', {
  configurable: true,
  writable: true,
  value: () => { lag += 60; return realNow() + lag; },
});
`;

type JsonAssertion = { fullName?: string; title?: string; status?: string; failureMessages?: string[] };
type JsonFile = { name?: string; status?: string; message?: string; assertionResults?: JsonAssertion[] };
type JsonReport = { numTotalTests?: number; numFailedTests?: number; numPassedTests?: number; testResults?: JsonFile[] };

const firstLines = (s: string, n: number): string =>
  s
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0)
    .slice(0, n)
    .join(' | ');

it(
  'F-OPS-202: the default SDK test suite passes with the network blocked and a slow clock, so the same commit always gives the same result',
  () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'f-ops-202-'));
    const setupPath = path.join(tmp, 'f-ops-202.setup.mjs');
    const configPath = path.join(tmp, 'f-ops-202.vitest.config.mts');
    const reportPath = path.join(tmp, 'report.json');
    try {
      fs.writeFileSync(setupPath, SETUP_SOURCE);
      const realConfigUrl = pathToFileURL(path.join(SDK_DIR, 'vitest.config.ts')).href;
      fs.writeFileSync(
        configPath,
        [
          `import base from ${JSON.stringify(realConfigUrl)};`,
          `const t = (base && base.test) || {};`,
          `const prior = t.setupFiles === undefined ? [] : Array.isArray(t.setupFiles) ? t.setupFiles : [t.setupFiles];`,
          `export default { ...base, root: ${JSON.stringify(SDK_DIR)}, test: { ...t, setupFiles: [...prior, ${JSON.stringify(setupPath)}] } };`,
          ``,
        ].join('\n'),
      );

      // A clean environment for the child: no variables of this (parent) vitest run.
      const env: NodeJS.ProcessEnv = {};
      for (const [k, v] of Object.entries(process.env)) {
        if (!/^(__)?VITEST/i.test(k) && k !== 'TEST') env[k] = v;
      }

      const vitestBin = path.join(SDK_DIR, 'node_modules', 'vitest', 'vitest.mjs');
      const child = spawnSync(
        process.execPath,
        [
          vitestBin,
          'run',
          ...FILTERS,
          '--config',
          configPath,
          '--root',
          SDK_DIR,
          '--reporter=json',
          '--outputFile',
          reportPath,
        ],
        { cwd: SDK_DIR, env, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 },
      );

      if (!fs.existsSync(reportPath)) {
        throw new Error(
          `the child vitest run wrote no report (exit ${child.status}); stderr: ${firstLines(child.stderr ?? '', 12)}`,
        );
      }
      const report = JSON.parse(fs.readFileSync(reportPath, 'utf8')) as JsonReport;
      const files = report.testResults ?? [];

      // The run must be real: the default-suite files were found and their tests ran.
      expect(files.length, 'the child run found no default-suite test file').toBeGreaterThan(0);
      expect(report.numTotalTests ?? 0, 'the child run executed no test').toBeGreaterThan(0);

      const failures: string[] = [];
      for (const f of files) {
        const rel = path.relative(SDK_DIR, f.name ?? '').replace(/\\/g, '/');
        const failed = (f.assertionResults ?? []).filter((a) => a.status === 'failed');
        for (const a of failed) {
          const msg = (a.failureMessages ?? []).join('\n');
          const blocked = msg.split(/\r?\n/).find((l) => l.includes('F-OPS-202 PoC: network blocked'));
          failures.push(
            `${rel} :: ${a.title ?? a.fullName} :: ${firstLines(msg, 2)}` +
              (blocked ? ` | cause: ${blocked.trim()}` : ''),
          );
        }
        if (failed.length === 0 && f.status === 'failed') {
          failures.push(`${rel} :: (file failed to load) :: ${firstLines(f.message ?? '', 2)}`);
        }
      }

      const summary =
        `child vitest exit ${child.status}; files ${files.length}; tests ${report.numTotalTests}, ` +
        `passed ${report.numPassedTests}, failed ${report.numFailedTests}.\n` +
        `Expected every default-suite test to pass with the network blocked and a slow clock, but these failed:\n  - ` +
        failures.join('\n  - ');
      expect(failures, summary).toEqual([]);
      expect(child.status, summary).toBe(0);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  },
  300_000,
);
