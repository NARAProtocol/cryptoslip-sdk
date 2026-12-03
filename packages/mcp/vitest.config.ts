import { configDefaults, defineConfig } from 'vitest/config';

// The default suite (`npm test`, which builds the SDK and this package first: see "pretest" in package.json).
// The same commit must always give the same result, so this suite:
// - never reads a live agent's CRYPTOSLIP_* settings and cannot reach the network (vitest.setup.ts);
// - leaves the git-ignored folder of throw-away proofs of concept alone (vitest.poc.config.ts runs those).
export default defineConfig({
  test: {
    environment: 'node',
    include: ['src/__tests__/**/*.test.ts'],
    exclude: [...configDefaults.exclude, 'src/__tests__/_poc/**'],
    setupFiles: ['./vitest.setup.ts'],
    testTimeout: 90_000,
  },
});
