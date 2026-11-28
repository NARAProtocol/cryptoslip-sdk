import { configDefaults, defineConfig } from 'vitest/config';

// The live suite (`npm run test:live`): read-only checks against Base mainnet through public RPC nodes.
// It needs the network and the current state of the chain, so a failure here can come from outside the code.
// That is why it is not part of `npm test`. It runs only the tests whose title starts with "[live]".
export default defineConfig({
  test: {
    environment: 'node',
    include: ['src/__tests__/**/*.test.ts'],
    exclude: [...configDefaults.exclude, 'src/__tests__/_poc/**', 'src/__tests__/regression/**'],
    setupFiles: ['./vitest.setup.ts'],
    env: { SDK_LIVE_TESTS: '1' },
    testNamePattern: /\[live\]/,
    testTimeout: 90_000,
  },
});
