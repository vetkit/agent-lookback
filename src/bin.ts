#!/usr/bin/env node
import { main } from './cli.js';

// `agent-lookback | head -1`: the reader went away. That is not an error worth a stack trace.
for (const stream of [process.stdout, process.stderr]) {
  stream.on('error', (error: NodeJS.ErrnoException) => {
    if (error.code === 'EPIPE') process.exit(0);
    throw error;
  });
}

const code = await main(process.argv.slice(2), {
  out: (text) => void process.stdout.write(`${text}\n`),
  err: (text) => void process.stderr.write(text),
  isTTY: process.stdout.isTTY === true,
  errIsTTY: process.stderr.isTTY === true,
  columns: process.stdout.columns ?? 80,
  errColumns: process.stderr.columns ?? 80,
  env: process.env,
});
process.exitCode = code;
