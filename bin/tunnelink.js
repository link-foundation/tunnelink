#!/usr/bin/env node
import { cli } from '../src/cli.js';
cli(process.argv.slice(2)).catch((error) => {
  const code = ['EACCES', 'EEXIST', 'ENOENT', 'EADDRINUSE'].includes(error.code)
    ? error.code
    : 'configuration or connection failed';
  console.error(`tunnelink: ${code}. See tunnelink docs or diagnose.`);
  process.exitCode = 1;
});
