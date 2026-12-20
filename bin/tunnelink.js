#!/usr/bin/env node
import { ConfigurationError } from '../src/config.js';
import { cli } from '../src/cli.js';
cli(process.argv.slice(2)).catch((error) => {
  const code = ['EACCES', 'EEXIST', 'ENOENT', 'EADDRINUSE'].includes(error.code)
    ? error.code
    : error instanceof ConfigurationError
      ? error.message
      : 'configuration or connection failed';
  console.error(`tunnelink: ${code}. See tunnelink docs or diagnose.`);
  process.exitCode = 1;
});
