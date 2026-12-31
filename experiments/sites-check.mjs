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
async function origin(name, handler = (req, res) => res.end(name)) {
  const app = http.createServer(handler);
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
    assert.equal(handle.inspector, undefined);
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
  await cliReload(config, updated);
  const tcp = (url) =>
    normalize({
      listen: config.listen.replace('http:', 'tcp:'),
      target: url.replace('http:', 'tcp:'),
    });
  await cliReload(tcp(site[0][1]), tcp(site[1][1]));
  console.log('Verified shared port, per-site health, reload and rollback');
  console.log('Verified TCP watcher switches a live target');
}
async function cliReload(initial, next) {
  save(initial);
  const child = spawn(
    process.execPath,
    ['bin/tunnelink.js', 'serve', '--watch', '--config', file],
    { stdio: 'ignore' }
  );
  let written = false;
  await live(child, async () => {
    if (!written) {
      assert.deepEqual(await request(first), [200, 'a']);
      save(next);
      written = true;
    }
    assert.deepEqual(await request(first), [200, 'b']);
  });
}
async function autoTLS() {
  const c = normalize({
    ...config,
    listen: `https://${ip}:${port}`,
    deny: ['127.0.0.2/32'],
  });
  const pooled = normalize({
    ...c,
    site: [...site, ['replicas.example.org', site[0][1], site[1][1]]],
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
    writeFileSync(path, render(pooled, tool, { privateData: true }));
    execFileSync('caddy', ['fmt', path], { env, stdio: 'pipe' });
    execFileSync('caddy', ['validate', '--config', path], {
      env,
      stdio: 'pipe',
    });
  }
  const proc = spawn('caddy', ['run', '--config', path], {
    env,
    stdio: [
      'ignore',
      'ignore',
      process.env.TUNNELINK_DEBUG === '1' ? 'inherit' : 'ignore',
    ],
  });
  await live(proc, async () => {
    const ca = readFileSync(join(dir, 'caddy/pki/authorities/local/root.crt'));
    assert.deepEqual(await request(first, ca), [200, 'a']);
    assert.deepEqual(await request(second, ca), [200, 'b']);
    assert.equal((await request(second, ca, '127.0.0.2'))[0], 403);
    const pool = 'replicas.example.org';
    const results = [
      (await request(pool, ca))[1],
      (await request(pool, ca))[1],
    ];
    assert.deepEqual(results.sort(), ['a', 'b']);
  });
  console.log(
    'Verified automatic private certificates, Caddy host routing, replica rotation and denied source'
  );
}
async function balance() {
  const healthy = [false, true];
  const calls = [];
  let stalled = true;
  const replicas = await Promise.all(
    ['a', 'b'].map(async (name, i) => {
      const portNumber = await origin('', (req, res) => {
        if (req.method === 'HEAD') {
          if (stalled && !i) {
            return;
          }
          res.writeHead(healthy[i] ? 204 : 503).end();
          return;
        }
        calls.push(name);
        if (req.method === 'POST') {
          req.socket.destroy();
          return;
        }
        res.end(name);
      });
      return `http://${ip}:${portNumber}`;
    })
  );
  const c = normalize({
    ...config,
    site: [[ip, ...replicas]],
    timeout: 4000,
    interval: 50,
  });
  const handle = await serve(c, { inspect: true });
  try {
    // The first HEAD never completes. The second must serve before our
    // two-second request deadline, well before the probe timeout.
    assert.deepEqual(await request(ip), [200, 'b']);
    assert.deepEqual(calls, ['b']);
    stalled = false;
    handle.reload(c);
    assert.deepEqual(
      (await testPaths(c)).map((r) => r.ok),
      [false, true]
    );
    assert.deepEqual(await request(ip), [200, 'b']);
    healthy[0] = true;
    await waitForResponse([200, 'a']);
    assert.deepEqual(await request(ip), [200, 'b']);
    assert.deepEqual(await request(ip), [200, 'a']);
    calls.length = 0;
    const result = await fetch(config.listen, {
      method: 'POST',
      body: 'once',
      signal: AbortSignal.timeout(2000),
    });
    assert.equal(result.status, 502);
    await result.text();
    assert.deepEqual(calls, ['b']);
    healthy.fill(false);
    await waitForResponse([503, '']);
    const count = calls.length;
    assert.deepEqual(await request(ip), [503, '']);
    assert.equal(calls.length, count);
    healthy[0] = true;
    await waitForResponse([200, 'a']);
    handle.reload({ ...c, deny: ['127.0.0.1/32'] });
    assert.deepEqual(await request(ip), [403, '']);
    assert.deepEqual(handle.inspector.history(), []);
  } finally {
    handle.close();
  }
  assert.throws(() => handle.reload(c));
  console.log(
    'Verified web rotation, stalled warm-up, outage, recovery and single submission'
  );
}
async function waitForResponse(expected) {
  for (let i = 0; i < 40; i++) {
    const [code, body] = await request(ip);
    if (code === expected[0] && body === expected[1]) {
      return;
    }
    await delay(25);
  }
  assert.deepEqual(await request(ip), expected);
}
async function inspect() {
  let seen;
  let count = 0;
  const target = await origin('', async (req, res) => {
    const chunks = [];
    for await (const chunk of req) {
      chunks.push(chunk);
    }
    count++;
    seen = {
      headers: req.headers,
      body: Buffer.concat(chunks),
      method: req.method,
      path: req.url,
    };
    res.writeHead(201).end();
  });
  const sample = normalize({
    ...config,
    site: [[ip, `http://${ip}:${target}`]],
  });
  const handle = await serve(sample, { inspect: true });
  const { history, replay, clear } = handle.inspector;
  const post = async (body) => {
    const result = await fetch(`${config.listen}/hook?secret=hidden`, {
      method: 'POST',
      body,
      headers: {
        'content-type': 'application/octet-stream',
        authorization: 'Bearer secret',
        cookie: 'secret',
        'x-api-key': 'secret',
      },
      signal: AbortSignal.timeout(2000),
    });
    assert.equal(result.status, 201);
    await result.text();
  };
  const payload = Buffer.alloc(65536, 255);
  try {
    assert.equal((await request(second))[0], 421);
    assert.deepEqual(history(), []);
    await post(payload);
    assert.equal(seen.headers.authorization, 'Bearer secret');
    const [item] = history();
    assert.deepEqual(item, {
      id: 1,
      method: 'POST',
      status: 201,
      bytes: 65536,
      ms: item.ms,
    });
    assert.equal(await replay(item.id), 201);
    assert.equal(count, 2);
    assert.deepEqual(seen.body, payload);
    assert.equal(seen.path, '/hook?secret=hidden');
    assert.equal(seen.method, 'POST');
    assert.equal(seen.headers['content-type'], 'application/octet-stream');
    assert.ok(!JSON.stringify(seen.headers).includes('secret'));
    await post(Buffer.alloc(65537));
    assert.equal(seen.body.length, 65537);
    assert.deepEqual(history(), [item]);
    for (let i = 0; i < 16; i++) {
      await post('x');
    }
    assert.equal(history().length, 16);
    await assert.rejects(replay(1));
    clear();
    assert.deepEqual(history(), []);
    await post('secret');
    const [{ id }] = history();
    handle.reload(config);
    assert.deepEqual(history(), []);
    await assert.rejects(replay(id));
  } finally {
    handle.close();
  }
  save(sample);
  const child = spawn(process.execPath, [
    'bin/tunnelink.js',
    'inspect',
    '--config',
    file,
  ]);
  const done = once(child, 'close');
  let output = '';
  child.stdout.on('data', (chunk) => {
    output += chunk;
  });
  try {
    for (let i = 0; i < 80 && !output && child.exitCode === null; i++) {
      await delay(50);
    }
    assert.ok(output.includes('replay ID'));
    await post('secret');
    child.stdin.end('list\nreplay 1\nclear\nlist\nquit\n');
    assert.equal((await done)[0], 0);
    assert.ok(output.includes('"method":"POST"'));
    assert.ok(output.includes('Replay status 201'));
    assert.ok(output.trim().endsWith('[]'));
    assert.ok(!output.includes('hidden'));
  } finally {
    child.kill();
    await done;
  }
  console.log(
    'Verified webhook replay, header filtering, limits, reload and CLI'
  );
}
try {
  await reload();
  await balance();
  await inspect();
  if (process.argv.includes('--caddy')) {
    await autoTLS();
  }
} finally {
  for (const server of servers) {
    server.close();
  }
  rmSync(dir, { recursive: true, force: true });
}
