import { configDefaults, defineConfig } from 'vitest/config';

// The default suite (`npm test`). The same commit must always give the same result, so this suite:
// - cannot reach the network (vitest.setup.ts replaces fetch);
// - skips the checks against live Base, which are opt-in: `npm run test:live` (vitest.live.config.ts);
// - leaves the git-ignored folder of throw-away proofs of concept alone (vitest.poc.config.ts runs those).
export default defineConfig({
  test: {
    environment: 'node',
    include: ['src/__tests__/**/*.test.ts'],
    exclude: [...configDefaults.exclude, 'src/__tests__/_poc/**'],
    setupFiles: ['./vitest.setup.ts'],
    testTimeout: 30_000,
  },
});
