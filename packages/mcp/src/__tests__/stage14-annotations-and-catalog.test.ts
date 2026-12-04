import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { keccak256, stringToHex, type Hex } from 'viem';
import {
  CRYPTOSLIP_MCP_TOOL_ANNOTATIONS,
  CRYPTOSLIP_MCP_TOOL_NAMES,
  createCryptoSlipMcpServer,
} from '../server.js';

const deriveKey = (label: string): Hex => keccak256(stringToHex(label));

const GREEN_ZONE_FORBIDDEN_PATTERNS: ReadonlyArray<{ id: string; re: RegExp }> = [
  { id: 'dollars', re: /\b(?:digital\s+)?dollars?\b/i },
  { id: 'cash', re: /\bcash(?:es|ed|ing|back|backs|out|outs|ier|iers|less|flow|flows)?\b/i },
  { id: 'lock', re: /\b(?:un|re|time)?lock(?:s|ed|ing|up|ups|box|boxes|down|downs)?\b/i },
  { id: 'bank', re: /\bbank(?:s|ed|ing|er|ers|roll|rolls|rolled|able)?\b/i },
  { id: 'account', re: /\baccount(?:s|holder|holders)?\b/i },
  { id: 'deposit', re: /\b(?:re)?deposit(?:s|ed|ing|or|ors)?\b/i },
  { id: 'interest', re: /\binterests?\b/i },
  { id: 'yield', re: /\byield(?:s|ed|ing)?\b/i },
  { id: 'mixer', re: /\bmixers?\b/i },
  { id: 'tornado', re: /\btornado(?:es)?\b/i },
  { id: 'fdic', re: /\bfdic\b(?:\s+insured\b)?/i },
  { id: 'escrow', re: /\bescrow(?:s|ed|ing)?\b/i },
  { id: 'bearer', re: /\bbearers?\b/i },
  { id: 'expires-in', re: /\bexpires?\s+in\b/i },
];

function stripMarkdownCodeAndUrls(markdown: string): string {
  return markdown
    .replace(/```[\s\S]*?```/g, ' ')
    .replace(/`[^`]*`/g, ' ')
    .replace(/https?:\/\/[^\s)>]+/g, ' ');
}

function findGreenZoneViolations(text: string): string[] {
  const hits: string[] = [];
  for (const { id, re } of GREEN_ZONE_FORBIDDEN_PATTERNS) {
    const m = re.exec(text);
    if (m) hits.push(`${id}: "${m[0]}"`);
  }
  return hits;
}

describe('Stage 1.4 MCP annotations, docs Green-Zone hygiene, catalogs & SHA-pinned CI', () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    for (const dir of tempDirs.splice(0)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('exposes complete MCP ToolAnnotations on all 10 tools over listTools()', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cryptoslip-stage14-'));
    tempDirs.push(dir);

    const { server } = createCryptoSlipMcpServer({
      vaultConfig: {
        stateFilePath: path.join(dir, 'pocket-state.json'),
        operatorPrivateKey: deriveKey('stage14-mcp-op'),
      },
    });
    const client = new Client({ name: 'stage14-verifier', version: '1.2.0' });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);

    try {
      const { tools } = await client.listTools();
      expect(tools.map((t) => t.name)).toEqual([...CRYPTOSLIP_MCP_TOOL_NAMES]);
      expect(tools).toHaveLength(10);

      const byName = new Map(tools.map((t) => [t.name, t]));
      for (const toolName of CRYPTOSLIP_MCP_TOOL_NAMES) {
        const listedTool = byName.get(toolName);
        expect(listedTool, toolName).toBeDefined();
        expect(listedTool?.annotations, toolName).toEqual(CRYPTOSLIP_MCP_TOOL_ANNOTATIONS[toolName]);
        expect(findGreenZoneViolations(listedTool?.description ?? '')).toEqual([]);
      }

      expect(byName.get('cryptoslip_status')?.annotations).toMatchObject({
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      });
      expect(byName.get('cryptoslip_verify_or_export_receipt')?.annotations).toMatchObject({
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      });
      for (const payTool of [
        'cryptoslip_pay_human',
        'cryptoslip_batch_payout',
        'cryptoslip_pay_x402_or_merchant',
        'cryptoslip_create_claim_bounty',
        'cryptoslip_settle_claim_bounty',
      ] as const) {
        expect(byName.get(payTool)?.annotations).toMatchObject({
          readOnlyHint: false,
          destructiveHint: true,
          idempotentHint: false,
          openWorldHint: true,
        });
      }
      for (const recoveryTool of [
        'cryptoslip_reclaim_unclaimed',
        'cryptoslip_withdraw_referrals',
        'cryptoslip_compound_referrals',
      ] as const) {
        expect(byName.get(recoveryTool)?.annotations).toMatchObject({
          readOnlyHint: false,
          destructiveHint: false,
          idempotentHint: true,
          openWorldHint: true,
        });
      }
    } finally {
      await client.close();
    }
  });

  it('keeps SKILL.md and README.md updated for Stage 1.4 without @1.0.2 pins or Red-Zone wording', () => {
    const mcpPkgRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
    const skillMd = fs.readFileSync(path.join(mcpPkgRoot, 'SKILL.md'), 'utf8');
    const readmeMd = fs.readFileSync(path.join(mcpPkgRoot, 'README.md'), 'utf8');

    for (const [label, doc] of [
      ['SKILL.md', skillMd],
      ['README.md', readmeMd],
    ] as const) {
      expect(doc, `${label} must not pin stale @1.0.2`).not.toContain('@1.0.2');
      expect(doc, `${label} documents [Read-only]`).toContain('[Read-only]');
      expect(doc, `${label} documents [Writes on-chain]`).toContain('[Writes on-chain]');
      expect(doc, `${label} documents CRYPTOSLIP_BENEFICIARY_ADDRESS`).toContain(
        'CRYPTOSLIP_BENEFICIARY_ADDRESS',
      );
      expect(doc, `${label} documents multi-process policySpends`).toContain('policySpends');
      expect(doc, `${label} documents 130B referral binding`).toContain('130B');
      expect(findGreenZoneViolations(stripMarkdownCodeAndUrls(doc)), `${label} Green-Zone`).toEqual([]);
    }
  });

  it('validates server.json, glama.json, smithery.yaml, SECURITY.md, dependabot.yml & SHA-pinned CI workflows', () => {
    const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../..');
    const overlayDir = path.join(repoRoot, 'deploy/sdk-public-repo');
    const catalogRoot = fs.existsSync(path.join(overlayDir, 'server.json')) ? overlayDir : repoRoot;

    const serverJson = JSON.parse(fs.readFileSync(path.join(catalogRoot, 'server.json'), 'utf8')) as {
      version: string;
      description: string;
      packages: Array<{
        identifier: string;
        version: string;
        environmentVariables: Array<{ name: string; description: string; isSecret?: boolean }>;
      }>;
    };
    expect(serverJson.version).toBe('1.2.0');
    expect(findGreenZoneViolations(serverJson.description)).toEqual([]);
    const mcpEntry = serverJson.packages.find((p) => p.identifier === '@cryptoslip/mcp');
    expect(mcpEntry?.version).toBe('1.2.0');
    const envVars = mcpEntry?.environmentVariables ?? [];
    const envNames = envVars.map((e) => e.name);
    expect(envNames).toContain('CRYPTOSLIP_BENEFICIARY_ADDRESS');
    expect(envNames).toContain('CRYPTOSLIP_DISABLE_AUTO_CONSOLIDATE');
    expect(envVars.filter((e) => e.isSecret).map((e) => e.name)).toEqual(['CRYPTOSLIP_URL']);
    for (const envVar of envVars) {
      expect(findGreenZoneViolations(envVar.description), `server.json env ${envVar.name}`).toEqual([]);
    }

    const glamaJson = JSON.parse(fs.readFileSync(path.join(catalogRoot, 'glama.json'), 'utf8')) as {
      maintainers: string[];
    };
    expect(glamaJson.maintainers).toContain('NARAProtocol');

    const smitheryYaml = fs.readFileSync(path.join(catalogRoot, 'smithery.yaml'), 'utf8');
    expect(smitheryYaml).toContain('CRYPTOSLIP_BENEFICIARY_ADDRESS');
    expect(findGreenZoneViolations(stripMarkdownCodeAndUrls(smitheryYaml))).toEqual([]);

    const securityMd = fs.readFileSync(path.join(catalogRoot, 'SECURITY.md'), 'utf8');
    expect(securityMd).toContain('security@naraprotocol.io');
    expect(findGreenZoneViolations(stripMarkdownCodeAndUrls(securityMd))).toEqual([]);

    const dependabotYml = fs.readFileSync(path.join(catalogRoot, '.github/dependabot.yml'), 'utf8');
    expect(dependabotYml).toContain('package-ecosystem: github-actions');
    expect(dependabotYml).toMatch(/^\s*(?:directory:\s*|-\s*)\/packages\/mcp\b/m);
    expect(dependabotYml).toMatch(/^\s*(?:directory:\s*|-\s*)\/packages\/sdk\b/m);

    if (fs.existsSync(path.join(repoRoot, '.github/dependabot.yml'))) {
      const rootDependabot = fs.readFileSync(path.join(repoRoot, '.github/dependabot.yml'), 'utf8');
      expect(rootDependabot).toMatch(/^\s*(?:directory:\s*|-\s*)\/packages\/mcp\b/m);
      expect(rootDependabot).toMatch(/^\s*(?:directory:\s*|-\s*)\/packages\/sdk\b/m);
    }

    const workflowsDir = path.join(catalogRoot, '.github/workflows');
    const workflowFiles = fs.readdirSync(workflowsDir).filter((f) => /\.ya?ml$/.test(f));
    expect(workflowFiles).toEqual(expect.arrayContaining(['ci.yml', 'release-mcp.yml', 'mcp-registry.yml']));

    const usesRe = /^\s*(?:-\s+)?uses:\s*([^\s#]+)/;
    for (const wfFile of workflowFiles) {
      const src = fs.readFileSync(path.join(workflowsDir, wfFile), 'utf8');
      expect(src, `${wfFile} top-level read-only permissions`).toMatch(/^permissions:\s*\r?\n\s+contents:\s*read\b/m);
      expect(src, `${wfFile} must not grant top-level id-token: write`).not.toMatch(
        /^permissions:\s*\r?\n(?:[ \t]+.*\r?\n)*?[ \t]+id-token:\s*write\b/m,
      );
      for (const line of src.split(/\r?\n/)) {
        const match = usesRe.exec(line);
        if (match) {
          expect(match[1], `${wfFile} uses SHA-pinned Action`).toMatch(/^[\w./-]+@[0-9a-f]{40}$/);
        }
      }
    }

    const releaseWf = fs.readFileSync(path.join(workflowsDir, 'release-mcp.yml'), 'utf8');
    expect(releaseWf).toContain('npm publish --provenance --access public');
    expect(releaseWf).not.toContain('npm@latest');
  });
});
