#!/usr/bin/env node
import { formatRedactedErrorMessage } from './pocketSlip.js';
import { startCryptoSlipStdioServer } from './server.js';

startCryptoSlipStdioServer().catch((err: unknown) => {
  const { message } = formatRedactedErrorMessage(err);
  process.stderr.write(`[@cryptoslip/mcp] Fatal startup error: ${message}\n`);
  process.exitCode = 1;
});
