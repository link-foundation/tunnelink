import { spawnSync } from 'node:child_process';
import assert from 'node:assert/strict';
import { mkdtempSync, statSync, readFileSync, rmSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import {
  add,
  multiply,
  delay,
  runEngine,
  normalize,
} from '../src/tunnelink.js';

const dir = mkdtempSync(join(tmpdir(), 'tunnelink-cli-'));
const link =
  'vless://11111111-2222-3333-4444-555555555555@private.invalid:443?security=tls';
function run(args, success = true) {
  const result = spawnSync(
    process.execPath,
    [resolve('bin/tunnelink.js'), ...args],
    { cwd: dir, input: 'q\n', encoding: 'utf8', timeout: 10000 }
  );
  assert.equal(result.status, success ? 0 : 1, args[0]);
  assert.doesNotMatch(
    result.stdout + result.stderr,
    /private.invalid|11111111/
  );
  return success ? result.stdout : result.stderr;
}
try {
  assert.equal(add(1, 2), 3);
  assert.equal(multiply(1, 2), 2);
  await delay(1);
  assert.match(run(['docs', 'firewall']), /allow/);
  assert.match(run(['migrate', link, '--output', '.lenv']), /Saved/);
  const file = join(dir, '.lenv');
  assert.match(readFileSync(file, 'utf8'), /^listen: /);
  if (process.platform !== 'win32') {
    assert.equal(statSync(file).mode & 0o777, 0o600);
  }
  run(['migrate', '--output', '.lenv'], false);
  assert.match(run(['export', 'sing-box']), /REDACTED/);
  assert.match(run(['export', 'sing-box', '--output', 'vpn.json']), /Saved/);
  assert.equal(
    JSON.parse(readFileSync(join(dir, 'vpn.json'), 'utf8')).outbounds[0].server,
    'private.invalid'
  );
  assert.equal(typeof JSON.parse(run(['diagnose'])).portFree, 'boolean');
  assert.match(run(['tui']), /diagnose/);
  assert.match(run(['install']), /Restart=always/);
  assert.match(run(['container']), /REDACTED/);
  assert.match(run(['run'], false), /Supply an HTTP health URL/);
  run(['test'], false);
  run(['reverse'], false);
  run(['serve'], false);
  await assert.rejects(runEngine(normalize({ via: [link] })));
  console.log(
    'CLI private file, diagnostics, service plan, menu and refusal checks passed'
  );
} finally {
  rmSync(dir, { recursive: true, force: true });
}
