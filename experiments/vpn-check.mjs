import { spawn, execFileSync } from 'node:child_process';
import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { createSecureServer } from 'node:http2';
import { setTimeout as delay } from 'node:timers/promises';
import assert from 'node:assert/strict';
import {
  normalize,
  readConfig,
  render,
  serve,
  testPaths,
} from '../src/tunnelink.js';

import { prepareNetwork, verifyRoutes } from './routing-check.mjs';
import { probe as httpProbe } from '../src/gateway.js';

const tun = process.argv.includes('--tun');
if (tun) {
  prepareNetwork();
}
await import('./wireguard-check.mjs');
// REALITY needs a TLS handshake endpoint. Keep both that endpoint and the
// HTTP probe on loopback, with fresh keys that never leave the fixture.
const name = 'fixture.invalid';
const pem = execFileSync(
  'openssl',
  [
    'req',
    '-x509',
    '-newkey',
    'ec',
    '-pkeyopt',
    'ec_paramgen_curve:prime256v1',
    '-nodes',
    '-subj',
    `/CN=${name}`,
    '-addext',
    `subjectAltName=DNS:${name}`,
    '-days',
    '1',
    '-keyout',
    '-',
  ],
  { stdio: ['ignore', 'pipe', 'ignore'] }
);
const handshake = createSecureServer({ key: pem, cert: pem });
const keys = generateKeyPairSync('x25519').privateKey.export({ format: 'jwk' });
const flow = 'xtls-rprx-vision';
let requests = 0;
const origin = createServer((req, res) => {
  requests++;
  res.writeHead(204);
  res.end();
});
async function listen(server) {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return server.address().port;
}
const handshakePort = await listen(handshake);
const probe = `http://127.0.0.1:${await listen(origin)}`;
const inbound = createServer();
const encrypted = createServer();
const port = await listen(inbound);
const securePort = await listen(encrypted);
await new Promise((resolve) => inbound.close(resolve));
await new Promise((resolve) => encrypted.close(resolve));
const uuid = '11111111-2222-3333-4444-555555555555';
// Keep Xray's generated domain rule, but send each outcome to a different
// loopback counter. No test name needs to resolve or leave the fixture.
async function verifyDomainRoutes(c) {
  let pooled = 0;
  const other = createServer((req, res) => {
    pooled++;
    res.writeHead(204);
    res.end();
  });
  const reserved = createServer();
  const proxy = `socks5://127.0.0.1:${await listen(reserved)}`;
  const config = {
    ...c,
    listen: proxy,
    direct: [],
    domains: ['.child.invalid', 'keyword:dept'],
  };
  const data = JSON.parse(render(config, 'xray', { privateData: true }));
  const destination = (tag, target) => ({
    protocol: 'freedom',
    tag,
    settings: { redirect: `127.0.0.1:${target}` },
  });
  const input = {
    inbounds: data.inbounds,
    outbounds: [
      destination('pool', await listen(other)),
      destination('direct', origin.address().port),
    ],
    routing: {
      domainStrategy: 'AsIs',
      rules: data.routing.rules.filter((rule) => rule.outboundTag === 'direct'),
    },
  };
  if (process.env.TUNNELINK_DEBUG === '1') {
    console.error('Fixture direct routes', input.routing.rules);
  }
  await new Promise((resolve) => reserved.close(resolve));
  const child = spawn('xray', ['run', '-config', 'stdin:'], {
    stdio: ['pipe', 'ignore', 'ignore'],
  });
  const done = once(child, 'close');
  child.stdin.on('error', () => {});
  child.stdin.end(JSON.stringify(input));
  try {
    const before = requests;
    const check = (host) =>
      httpProbe([proxy], { ...c, probe: `http://${host}/` });
    for (let i = 0; ; i++) {
      await delay(50);
      assert.equal(child.exitCode, null);
      try {
        await check('app.child.invalid');
        break;
      } catch (error) {
        if (error.code !== 'ECONNREFUSED' || i >= 29) {
          throw error;
        }
      }
    }
    assert.equal(requests, before + 1);
    await check('child.invalid');
    await check('app.childXinvalid');
    assert.equal(pooled, 2);
    assert.equal(requests, before + 1);
    await check('mydeptapp.invalid');
    assert.equal(requests, before + 2);
    assert.equal(pooled, 2);
    console.log('Verified Xray subdomain-only direct routing');
  } finally {
    child.kill();
    await done;
    other.close();
  }
}
async function verifyMigration(engine) {
  const source = engine === 'sing-box' ? 'xray' : 'sing-box';
  const link = `vless://${uuid}@127.0.0.1:${securePort}?security=reality&sni=${name}&fp=chrome&pbk=${keys.x}&sid=0123&flow=${flow}`;
  const profile = render(normalize({ via: [link], probe }), source, {
    privateData: true,
  });
  const migrated = normalize({ ...readConfig(profile), engine });
  assert.equal(migrated.probe, probe);
  const before = requests;
  const [valid] = await testPaths(migrated);
  assert.ok(valid.ok && requests > before, engine);
  const after = requests;
  const [bad] = await testPaths({
    ...migrated,
    via: [[migrated.via[0][0].replace(uuid, randomUUID())]],
  });
  assert.equal(bad.ok, false, engine);
  assert.equal(requests, after, engine);
  console.log(
    `Verified REALITY and Vision migration from ${source} to ${engine}`
  );
}
async function verifyHttps(vless, source, engine) {
  const root = mkdtempSync(join(tmpdir(), 'tunnelink-proxy-'));
  const original = process.env.SSL_CERT_FILE;
  try {
    const key = join(root, 'proxy.pem');
    const cert = join(root, 'ca.pem');
    writeFileSync(key, pem, { mode: 0o600 });
    writeFileSync(
      cert,
      pem.subarray(pem.indexOf('-----BEGIN CERTIFICATE-----'))
    );
    process.env.SSL_CERT_FILE = cert;
    await verifyMixed(vless, 'https', source, engine, { key, cert });
  } finally {
    if (original === undefined) {
      delete process.env.SSL_CERT_FILE;
    } else {
      process.env.SSL_CERT_FILE = original;
    }
    rmSync(root, { recursive: true, force: true });
  }
}
async function verifyMixed(vless, scheme, source, engine, credentials) {
  const temp = createServer();
  const listenAt = await listen(temp);
  await new Promise((resolve) => temp.close(resolve));
  const listener = `${scheme}://fixture:p%40ss@127.0.0.1:${listenAt}`;
  const via = credentials ? `${listener}?sni=${name}` : listener;
  const proxy = await serve(
    normalize({
      ...credentials,
      listen: listener,
      target: `tcp://127.0.0.1:${port}`,
    })
  );
  try {
    const profile = render(normalize({ via: [[via, vless]], probe }), source, {
      privateData: true,
    });
    const migrated = normalize({ ...readConfig(profile), engine });
    const before = requests;
    const [valid] = await testPaths(migrated);
    assert.ok(valid.ok && requests > before, `${scheme} via ${engine}`);
    const after = requests;
    const [bad] = await testPaths({
      ...migrated,
      via: [[via.replace('p%40ss', 'wrong'), vless]],
    });
    assert.equal(bad.ok, false);
    if (credentials) {
      const [wrongName] = await testPaths({
        ...migrated,
        via: [[via.replace(name, 'wrong.invalid'), vless]],
      });
      assert.equal(wrongName.ok, false);
    }
    assert.equal(requests, after);
    console.log(
      scheme === 'socks5'
        ? 'Verified mixed SOCKS5 and VLESS migration'
        : `Verified mixed ${scheme.toUpperCase()} and VLESS migration`,
      `from ${source} to ${engine}`
    );
  } finally {
    proxy.close();
  }
}
// Reproduce cold startup on a slow CPU without changing the remote peer.
async function verifyColdStart(c, path) {
  const dir = mkdtempSync(join(tmpdir(), 'cold-start-'));
  const search = process.env.PATH;
  try {
    assert.ok(!dir.includes(':'));
    writeFileSync(
      join(dir, 'sing-box'),
      '#!/bin/sh\nsleep 2\nPATH=${PATH#*:} exec sing-box "$@"\n',
      { mode: 0o700 }
    );
    process.env.PATH = `${dir}:${search}`;
    const before = requests;
    const [result] = await testPaths({ ...c, via: [path], timeout: 5000 });
    assert.ok(result.ok && requests > before, 'cold engine within timeout');
    console.log('Verified HTTP probe after delayed engine startup');
  } finally {
    process.env.PATH = search;
    rmSync(dir, { recursive: true, force: true });
  }
}
const proc = spawn('sing-box', ['run', '-c', 'stdin'], {
  stdio: ['pipe', 'ignore', 'ignore'],
});
const closed = once(proc, 'close');
proc.stdin.on('error', () => {});
proc.stdin.end(
  JSON.stringify({
    inbounds: [
      {
        type: 'vless',
        listen: '127.0.0.1',
        listen_port: port,
        users: [{ uuid }],
      },
      {
        type: 'vless',
        listen: '127.0.0.1',
        listen_port: securePort,
        users: [{ uuid, flow }],
        tls: {
          enabled: true,
          server_name: name,
          reality: {
            enabled: true,
            handshake: { server: '127.0.0.1', server_port: handshakePort },
            private_key: keys.d,
            short_id: ['0123'],
          },
        },
      },
    ],
    outbounds: [{ type: 'direct' }],
  })
);
try {
  await delay(250);
  assert.equal(proc.exitCode, null);
  for (const engine of ['sing-box', 'xray']) {
    await verifyMigration(engine);
    const c = normalize({
      engine,
      probe,
      via: [
        `vless://22222222-2222-3333-4444-555555555555@127.0.0.1:${port}?security=none`,
        `vless://${uuid}@127.0.0.1:${port}?security=none`,
      ],
      direct: ['geoip:private', 'geoip:ru'],
      domains: ['geosite:category-ru', 'keyword:dept'],
    });
    execFileSync(
      engine,
      engine === 'sing-box'
        ? ['check', '-c', 'stdin']
        : ['run', '-test', '-config', 'stdin:'],
      {
        input: render(c, engine, { privateData: true }),
        stdio: ['pipe', 'ignore', 'pipe'],
      }
    );
    const [refused, result] = await testPaths(c);
    assert.equal(refused.ok, false, engine);
    assert.equal(result.ok, true, engine);
    const [bad, good] = c.via;
    const nested = await testPaths({
      ...c,
      via: [
        [...bad, ...good],
        [...good, ...good],
        [...good, ...bad],
      ],
    });
    assert.deepEqual(
      nested.map((p) => p.ok),
      [false, true, false],
      engine
    );
    console.log(
      `Verified nested VLESS forwarding and rejection at either hop with ${engine}`
    );
    const source = engine === 'xray' ? 'sing-box' : 'xray';
    await verifyHttps(good[0], source, engine);
    for (const scheme of ['socks5', 'http']) {
      await verifyMixed(good[0], scheme, source, engine);
    }
    if (engine === 'sing-box') {
      if (process.platform === 'linux') {
        await verifyColdStart(c, good);
      }
      await verifyMixed(good[0], 'socks5', engine, engine);
      await verifyRoutes(c, tun);
    } else {
      await verifyDomainRoutes(c);
    }
    console.log(
      `${engine} accepted the configuration and forwarded an HTTP probe`
    );
  }
} finally {
  proc.kill();
  await closed;
  origin.close();
  handshake.close();
}
