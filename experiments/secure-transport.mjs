import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import net from 'node:net';
import ssh from 'ssh2';
import { normalize, serve, reverse } from '../src/tunnelink.js';
import { dial, take } from '../src/transport.js';
import { endpoint } from '../src/config.js';
import { createHash } from 'node:crypto';

const root = mkdtempSync(join(tmpdir(), 'tunnelink-'));
const host = '127.0.0.1';
const dir = (name) => join(root, name);
async function listener() {
  const server = net.createServer((socket) => socket.pipe(socket));
  server.listen(0, host);
  await once(server, 'listening');
  return server;
}
async function port() {
  const server = await listener();
  const p = server.address().port;
  server.close();
  return p;
}
const echo = await listener();
const target = `tcp://${host}:${echo.address().port}`;
async function send(c, chain, dest = target) {
  const socket = await dial(chain, endpoint(dest), c);
  try {
    socket.write('hello');
    assert.equal((await take(socket, 5)).toString(), 'hello');
  } finally {
    socket.destroy();
  }
}
async function encrypted() {
  const key = dir('key.pem'),
    cert = dir('cert.pem');
  execFileSync(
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
      '/CN=localhost',
      '-addext',
      'subjectAltName=DNS:localhost,IP:127.0.0.1',
      '-days',
      '1',
      '-keyout',
      key,
      '-out',
      cert,
    ],
    { stdio: 'ignore' }
  );
  for (const protocol of [
    'https',
    'vless://11111111-2222-3333-4444-555555555555',
  ]) {
    const listen =
      protocol === 'https'
        ? `https://${host}:${await port()}`
        : `${protocol}@${host}:${await port()}`;
    const c = normalize({ listen, target, key, cert, ca: cert });
    const gateway = await serve(c);
    try {
      await send(c, [listen]);
      await assert.rejects(
        send({ ...c, key: undefined, cert: undefined }, [listen])
      );
    } finally {
      gateway.close();
    }
  }
}
async function secureShell() {
  const keys = ssh.utils.generateKeyPairSync('ed25519');
  const pin = createHash('sha256')
    .update(ssh.utils.parseKey(keys.public).getPublicSSH())
    .digest('base64')
    .replace(/=+$/, '');
  const key = dir('id'),
    clientKey = dir('id.pub');
  writeFileSync(key, keys.private);
  writeFileSync(clientKey, keys.public);
  const listen = `ssh://user@${host}:${await port()}?pin=${encodeURIComponent(pin)}`;
  const remote = `tcp://${host}:${await port()}`;
  const c = normalize({
    listen,
    target,
    key,
    clientKey,
    identity: key,
    via: [listen],
    reverse: remote,
  });
  const gateway = await serve({ ...c, via: [] });
  try {
    await send(c, [listen]);
    await assert.rejects(send(c, [`${listen}bad`]));
    const handle = await reverse(c);
    try {
      await send(c, [], remote);
    } finally {
      handle.close();
      await handle.closed;
    }
  } finally {
    gateway.close();
  }
}
try {
  await encrypted();
  await secureShell();
  console.log('Mutual TLS, HTTPS CONNECT, VLESS, SSH and reverse SSH passed');
} finally {
  echo.close();
  rmSync(root, { recursive: true, force: true });
}
