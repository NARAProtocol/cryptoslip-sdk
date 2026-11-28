import { defineConfig } from 'vitest/config';

// Runs one throw-away proof of concept from src/__tests__/_poc/ (a git-ignored folder).
// The audit helper `poc_run` copies a PoC there, runs it with this config and removes the copy
// (contracts/audits/sdk-mcp-2026-11-22/program/env.sh). The default suite never looks into that folder.
// A PoC sees the SDK as the built packages/sdk/dist: build the SDK after changing its source.
export default defineConfig({
  test: {
    environment: 'node',
    include: ['src/__tests__/_poc/**/*.test.ts'],
    setupFiles: ['./vitest.setup.ts'],
    testTimeout: 30_000,
  },
});
