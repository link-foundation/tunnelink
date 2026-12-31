import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { requireValue } from './config.js';

function decode(data) {
  // sing-box geoip export can produce JSON even when the file ends in .srs.
  if (data.subarray(0, 3).toString() !== 'SRS') {
    return data.toString('utf8');
  }
  const dir = mkdtempSync(join(tmpdir(), 'tunnelink-rules-'));
  try {
    const file = join(dir, 'rules.json');
    const result = spawnSync(
      'sing-box',
      ['rule-set', 'decompile', 'stdin', '-o', file],
      { input: data, stdio: ['pipe', 'ignore', 'ignore'], timeout: 30000 }
    );
    requireValue(result.status === 0, 'Cannot decompile SRS with sing-box');
    return readFileSync(file, 'utf8');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// Never follow paths or remote URLs embedded in a vendor configuration.
export function ruleFiles(entries = []) {
  const sources = new Map();
  for (const entry of entries) {
    const separator = entry.indexOf('=');
    const tag = entry.slice(0, separator);
    requireValue(
      separator > 0 && !sources.has(tag),
      'Specify each rule set once as TAG=FILE'
    );
    const source = decode(readFileSync(entry.slice(separator + 1)));
    sources.set(tag, JSON.parse(source));
  }
  return sources;
}
