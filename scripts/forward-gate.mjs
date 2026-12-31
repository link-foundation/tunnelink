import { Parser } from 'links-notation';
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import assert from 'node:assert/strict';
import * as api from '../src/tunnelink.js';

const read = (file) => readFileSync(file, 'utf8').replaceAll('\r\n', '\n');
const digest = (file) => createHash('sha256').update(read(file)).digest('hex');
const commands = [
  'serve',
  'inspect',
  'test',
  'diagnose',
  'export',
  'migrate',
  'install',
  'reverse',
  'container',
  'docs',
  'tui',
  'run',
];
const behaviors = [
  'routeVerification',
  'nativeRouting',
  'directMigration',
  'domainRouting',
  'httpHealth',
  'replicas',
  'mixedMigration',
  'xrayProxy',
  'xrayDns',
  'gatewayReload',
  'relayPaths',
  'protocolFailover',
  'clientPolicy',
  'nestedVLESS',
  'realityMigration',
  'dnsVerification',
  'sites',
  'inspection',
  'caddy',
  'ingress',
  'ngrok',
  'reconnect',
  'socksAuth',
  'fragments',
  'reverseUDP',
  'streamRefusal',
  'ruleFiles',
  'wireguard',
  'engineStartup',
  'engineReadiness',
  'bindingAuth',
];
const native = ['tcp', 'udp', 'cidr', 'refusal', 'shutdown', 'halfClose'];
const files = [
  'bin/tunnelink.js',
  'src/config.js',
  'src/tunnelink.js',
  'src/gateway.js',
  'src/ingress.js',
  'src/inspector.js',
  'src/sites.js',
  'src/origins.js',
  'src/reverse-udp.js',
  'src/rule-files.js',
  'src/wireguard.js',
  'src/index.d.ts',
  'src/transport.js',
  'src/forward.js',
  'src/cli.js',
  'src/system.js',
  'src/vpn.js',
  'src/adapters.js',
  'rust/src/main.rs',
  'rust/policy.lino',
  'rust/Cargo.lock',
  'rust/Cargo.toml',
  'package-lock.json',
  'tests/fixtures/policy.tsv',
  'tests/tunnelink.test.js',
  'experiments/forward-check.mjs',
  'experiments/reload-check.mjs',
  'experiments/cli-check.mjs',
  'examples/protocol-failover.lenv',
  'examples/split-routing.lenv',
  'experiments/secure-transport.mjs',
  'experiments/client-check.mjs',
  'experiments/sites-check.mjs',
  'experiments/service-check.mjs',
  'experiments/linux-check.sh',
  'experiments/vpn-check.mjs',
  'experiments/wireguard-check.mjs',
  'experiments/routing-check.mjs',
  'scripts/forward-gate.mjs',
];
const inventory = JSON.parse(read('rust/features.json'));
function readiness() {
  const keys = [
    ...commands.map((k) => `cli.${k}`),
    ...Object.keys(api).map((k) => `api.${k}`),
    ...behaviors.map((k) => `behavior.${k}`),
    ...native.map((k) => `native.${k}`),
  ];
  assert.deepEqual(Object.keys(inventory).sort(), keys.sort());
  for (const key of keys) {
    const item = inventory[key];
    assert.equal(item.status, 'complete', key);
    assert.equal(
      item.owner,
      key.startsWith('native.') ? 'rust-adapter' : 'javascript',
      key
    );
    assert.ok(
      item.evidence && read(item.evidence).includes(item.assertion),
      key
    );
    assert.deepEqual(Object.keys(item).sort(), [
      'assertion',
      'evidence',
      'owner',
      'status',
    ]);
  }
  const actual = [...read('src/cli.js').matchAll(/case '([^']+)':/g)].map(
    (m) => m[1]
  );
  assert.deepEqual([...actual, 'docs'].sort(), commands.sort());
}
function translate() {
  const links = new Parser().parse(read('rust/policy.lino'));
  assert.equal(links.length, 1);
  assert.equal(links[0].id, 'decision');
  const rules = links[0].values.map((v) => {
    assert.equal(v.values.length, 0);
    return v.id;
  });
  assert.deepEqual(
    rules,
    ['deny', 'allow', 'reject'],
    'Refuse unsupported decision semantics'
  );
  const branches = rules
    .slice(0, -1)
    .map(
      (rule) => `    if c.${rule}.iter().any(|rule| rule.matches(peer)) {
        return ${rule === 'allow'};
    }`
    )
    .join('\n');
  return `// Generated from policy.lino by scripts/forward-gate.mjs.
use super::{Config, IpAddr};

pub(super) fn allowed(c: &Config, peer: IpAddr) -> bool {
${branches}
    false
}
`;
}
function generate(write) {
  const dir = mkdtempSync(join(tmpdir(), 'forward-'));
  try {
    const generated = translate();
    const dest = 'rust/src/generated.rs';
    writeFileSync(join(dir, 'generated.rs'), generated);
    if (write) {
      writeFileSync(dest, generated);
    }
    assert.equal(read(dest), read(join(dir, 'generated.rs')));
    const hashes = Object.fromEntries(
      [...files, dest, 'rust/features.json'].map((file) => [file, digest(file)])
    );
    if (write) {
      writeFileSync(
        'rust/sources.json',
        `${JSON.stringify(hashes, null, 2)}\n`
      );
    }
    assert.deepEqual(JSON.parse(read('rust/sources.json')), hashes);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
readiness();
if (process.argv.includes('--check') || process.argv.includes('--write')) {
  generate(process.argv.includes('--write'));
}
