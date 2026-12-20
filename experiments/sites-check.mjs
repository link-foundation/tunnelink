import { spawn, execFileSync } from 'node:child_process';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { setTimeout as delay } from 'node:timers/promises';
import https from 'node:https';
import http from 'node:http';
import { normalize, render, serve, testPaths } from '../src/tunnelink.js';

const ip = '127.0.0.1';
const dir = mkdtempSync(join(tmpdir(), 'tunnelink-sites-'));
const servers = [];
async function origin(name) {
  const app = http.createServer((req, res) => res.end(name));
  servers.push(app);
  app.listen(0, ip);
  await once(app, 'listening');
  return app.address().port;
}
const file = join(dir, 'web.lenv');
const first = 'alpha.example.org';
const second = 'beta.example.org';
const port = await origin('');
await new Promise((resolve) => servers.pop().close(resolve));
const site = [
  [first, `http://${ip}:${await origin('a')}`],
  [second, `http://${ip}:${await origin('b')}`],
];
const config = normalize({ site, listen: `http://${ip}:${port}` });
const updated = { ...config, site: [[first, site[1][1]]] };
const save = (c) =>
  writeFileSync(file, render(c, 'lenv', { privateData: true }));

function request(host, ca, localAddress) {
  return new Promise((resolve, reject) => {
    const req = (ca ? https : http).get(
      {
        host: ip,
        port,
        localAddress,
        headers: { host },
        agent: false,
        timeout: 2000,
        ...(ca ? { ca, servername: host } : {}),
      },
      (res) => {
        let body = '';
        res.on('data', (chunk) => {
          body += chunk;
        });
        res.on('end', () => resolve([res.statusCode, body]));
        res.on('error', reject);
      }
    );
    req.on('timeout', () => req.destroy(new Error('Web fixture timeout')));
    req.on('error', reject);
  });
}
async function live(child, check) {
  const done = once(child, 'close');
  try {
    for (let i = 0; i < 80; i++) {
      if (child.exitCode !== null) {
        break;
      }
      try {
        await check();
        return;
      } catch {
        await delay(50);
      }
    }
    await check();
  } finally {
    child.kill();
    await done;
  }
}
async function reload() {
  const handle = await serve(config);
  try {
    assert.deepEqual(await request(first), [200, 'a']);
    assert.deepEqual(await request(second), [200, 'b']);
    assert.throws(() =>
      handle.reload({ ...updated, site: [[first, 'tcp://localhost:9000']] })
    );
    assert.deepEqual(await request(first), [200, 'a']);
    handle.reload(updated);
    assert.deepEqual(await request(first), [200, 'b']);
    assert.deepEqual(await request(second), [421, '']);
    handle.reload({ ...updated, deny: ['127.0.0.1/32'] });
    assert.deepEqual(await request(first), [403, '']);
    assert.deepEqual(
      (await testPaths(config)).map(({ index, ok }) => [index, ok]),
      [
        [0, true],
        [1, true],
      ]
    );
  } finally {
    handle.close();
  }
  save(config);
  const child = spawn(
    process.execPath,
    ['bin/tunnelink.js', 'serve', '--watch', '--config', file],
    { stdio: 'ignore' }
  );
  let written = false;
  await live(child, async () => {
    if (!written) {
      assert.deepEqual(await request(first), [200, 'a']);
      save(updated);
      written = true;
    }
    assert.deepEqual(await request(first), [200, 'b']);
  });
  console.log('Verified shared port, per-site health, reload and rollback');
}
async function autoTLS() {
  const c = normalize({
    ...config,
    listen: `https://${ip}:${port}`,
    deny: ['127.0.0.2/32'],
  });
  const env = {
    ...process.env,
    XDG_DATA_HOME: dir,
    XDG_CONFIG_HOME: dir,
    HOME: dir,
    GOMAXPROCS: '1',
  };
  const path = join(dir, 'Caddyfile');
  for (const tool of ['caddy', 'caddy-local']) {
    writeFileSync(path, render(c, tool, { privateData: true }));
    execFileSync('caddy', ['fmt', path], { env, stdio: 'pipe' });
    execFileSync('caddy', ['validate', '--config', path], {
      env,
      stdio: 'pipe',
    });
  }
  const proc = spawn('caddy', ['run', '--config', path], {
    env,
    stdio: 'ignore',
  });
  await live(proc, async () => {
    const ca = readFileSync(join(dir, 'caddy/pki/authorities/local/root.crt'));
    assert.deepEqual(await request(first, ca), [200, 'a']);
    assert.deepEqual(await request(second, ca), [200, 'b']);
    assert.equal((await request(second, ca, '127.0.0.2'))[0], 403);
  });
  console.log(
    'Verified automatic private certificates, two Caddy sites and denied source'
  );
}
try {
  await reload();
  if (process.argv.includes('--caddy')) {
    await autoTLS();
  }
} finally {
  for (const server of servers) {
    server.close();
  }
  rmSync(dir, { recursive: true, force: true });
}
