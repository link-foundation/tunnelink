import { installService } from '../src/system.js';
import { normalize, readConfig } from '../src/tunnelink.js';
import { execFileSync } from 'node:child_process';
import assert from 'node:assert/strict';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
  copyFileSync,
} from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';

const root = mkdtempSync(join(tmpdir(), 'tunnelink-fixture-'));
const etc = join(root, 'etc');
const units = join(etc, 'systemd/system');
const unit = join(units, 'tunnelink.service');
const file = join(etc, 'tunnelink/service.lenv');
const config = normalize({
  via: ['socks5://127.0.0.1:1080'],
  probe: 'http://127.0.0.1:8080',
  engine: 'sing-box',
});
const actions = [];
const record = (args) => Boolean(actions.push(args.join(' ')));
const verify = () => {
  assert.deepEqual(normalize(readConfig(readFileSync(file, 'utf8'))), config);
  assert.equal(statSync(file).mode & 0o777, 0o600);
  assert.match(readFileSync(unit, 'utf8'), /Restart=always/);
  return true;
};
try {
  mkdirSync(units, { recursive: true });
  writeFileSync(unit, 'existing');
  await assert.rejects(installService(config, etc, record, verify), {
    code: 'EEXIST',
  });
  assert.equal(readFileSync(unit, 'utf8'), 'existing');
  assert.equal(existsSync(file), false);
  assert.deepEqual(actions, []);
  rmSync(unit);
  await assert.rejects(
    installService(config, etc, record, () => {
      verify();
      throw new Error('startup failed');
    }),
    /startup failed/
  );
  assert.deepEqual(actions, [
    'daemon-reload',
    'enable --now tunnelink',
    'is-active tunnelink',
    'disable --now tunnelink',
    'daemon-reload',
  ]);
  assert.ok(!existsSync(file) && !existsSync(unit));
  for (const dnsCheck of ['mismatch', 'failed']) {
    await assert.rejects(
      installService(
        { ...config, dnsCheck: 'fixture.invalid', dnsExpected: '192.0.2.9' },
        etc,
        record,
        () => ({ service: true, dnsCheck })
      ),
      /DNS verification/
    );
    assert.deepEqual(actions.slice(-2), [
      'disable --now tunnelink',
      'daemon-reload',
    ]);
    assert.ok(!existsSync(file) && !existsSync(unit));
  }
  console.log('Verified DNS failure rolls back service installation');
  for (const routeChecks of [['matched', 'mismatch'], ['failed'], []]) {
    await assert.rejects(
      installService(
        {
          ...config,
          routeCheck: [
            ['lo', '127.0.0.1'],
            ['tunnelink', '192.0.2.1'],
          ],
        },
        etc,
        record,
        () => ({ service: true, routeChecks })
      ),
      /Route verification/
    );
    assert.deepEqual(actions.slice(-2), [
      'disable --now tunnelink',
      'daemon-reload',
    ]);
    assert.ok(!existsSync(file) && !existsSync(unit));
  }
  console.log('Verified route failure rolls back service installation');
  assert.equal(await installService(config, etc, record, verify), true);
  await assert.rejects(installService(config, etc, record, verify), {
    code: 'EEXIST',
  });
  verify();
  if (process.argv.includes('--systemd')) {
    const bin = join(root, 'usr/local/bin');
    mkdirSync(bin, { recursive: true });
    copyFileSync('bin/tunnelink.js', join(bin, 'tunnelink'));
    for (const target of [
      'sysinit',
      'basic',
      'local-fs',
      'sockets',
      'paths',
      'timers',
      'slices',
      'network-online',
      'multi-user',
    ]) {
      const name = `${target}.target`;
      copyFileSync(join('/usr/lib/systemd/system', name), join(units, name));
    }
    execFileSync('systemd-analyze', [
      'verify',
      `--root=${root}`,
      '--man=no',
      'tunnelink.service',
    ]);
    execFileSync('systemctl', [
      `--root=${root}`,
      'enable',
      'tunnelink.service',
    ]);
    assert.equal(
      execFileSync(
        'systemctl',
        [`--root=${root}`, 'is-enabled', 'tunnelink.service'],
        { encoding: 'utf8' }
      ).trim(),
      'enabled'
    );
  }
  console.log(
    'Private service configuration, rollback and boot enablement checks passed'
  );
} finally {
  rmSync(root, { recursive: true, force: true });
}
