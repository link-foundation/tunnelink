import { checkClients } from './client-check.mjs';
import { readFileSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import net from 'node:net';
import dgram from 'node:dgram';
import http from 'node:http';
import https from 'node:https';
import ssh from 'ssh2';
import {
  normalize,
  serve,
  reverse,
  testPaths,
  readConfig,
} from '../src/tunnelink.js';
import { dial, take } from '../src/transport.js';
import { endpoint } from '../src/config.js';
import { runContainer } from '../src/system.js';
import { setTimeout as delay } from 'node:timers/promises';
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
// Closing a probe frees its port immediately. A later probe must not
// assign the same port to a second listener before the first one binds.
const assigned = new Set();
async function port() {
  for (let attempt = 0; attempt < 32; attempt++) {
    const server = await listener();
    const p = server.address().port;
    await new Promise((resolve) => server.close(resolve));
    if (!assigned.has(p)) {
      assigned.add(p);
      return p;
    }
  }
  throw new Error('Cannot allocate distinct loopback fixture ports');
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
  await checkClients(dir, port, target);
  if (process.argv.includes('--docker')) {
    await container(key, cert);
  }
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
async function container(key, cert) {
  const localPort = await port();
  const c = normalize({
    image: 'tunnelink-fixture:local',
    containerPort: 8080,
    target: `tcp://127.0.0.1:${localPort}`,
    listen: `tls://127.0.0.1:${await port()}`,
    key,
    cert,
    ca: cert,
    timeout: 2000,
  });
  const proc = runContainer(c);
  let gateway;
  try {
    let ports;
    for (let i = 0; i < 60; i++) {
      ports = execFileSync(
        'docker',
        ['ps', '--filter', `ancestor=${c.image}`, '--format', '{{.Ports}}'],
        { encoding: 'utf8' }
      ).trim();
      if (ports) {
        break;
      }
      await delay(100);
    }
    assert.equal(ports, `127.0.0.1:${localPort}->8080/tcp`);
    gateway = await serve(c);
    const http = async (client) => {
      const sock = await dial([], endpoint(c.listen), client);
      try {
        sock.write('GET / HTTP/1.0\r\nHost: localhost\r\n\r\n');
        assert.match((await take(sock, 12)).toString(), /^HTTP\/1\.[01] 200/);
      } finally {
        sock.destroy();
      }
    };
    await http(c);
    await assert.rejects(http({ ...c, key: undefined, cert: undefined }));
    console.log(
      'Verified Docker loopback publication and client certificate enforcement'
    );
  } finally {
    gateway?.close();
    proc.close();
    await proc.closed;
  }
}
async function publish(c) {
  const app = http.createServer((req, res) => {
    res.writeHead(201, { 'content-type': 'application/json' });
    res.end(
      JSON.stringify({ url: req.url, headers: req.headers, method: req.method })
    );
  });
  app.on('upgrade', (req, socket, head) => {
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n'
    );
    socket.write(head);
    socket.pipe(socket);
  });
  app.listen(0, host);
  await once(app, 'listening');
  const handles = [];
  const hostname = 'app.example.org';
  const listen = `https://reader:access@${host}:${await port()}`;
  const edge = normalize({
    hostname,
    listen,
    key: dir('key.pem'),
    cert: dir('cert.pem'),
    target: c.reverse.replace('tcp:', 'http:'),
  });
  const trace = (msg) => {
    if (process.env.TUNNELINK_DEBUG) {
      console.error(msg);
    }
  };
  const call = (name, auth) =>
    new Promise((resolve, reject) => {
      const req = https.request(
        {
          host,
          port: endpoint(listen).port,
          method: 'POST',
          path: '/path?q=1',
          auth,
          ca: readFileSync(edge.cert),
          servername: 'localhost',
          agent: false,
          headers: {
            host: name,
            'x-forwarded-for': '192.0.2.1',
            forwarded: 'invalid',
          },
        },
        (res) => {
          trace(res.statusCode);
          let body = '';
          res.on('data', (data) => {
            body += data;
          });
          res.on('end', () => resolve({ status: res.statusCode, body }));
        }
      );
      req.on('error', reject);
      req.end();
    });
  try {
    handles.push(await serve({ ...c, target: undefined, via: [] }));
    handles.push(await serve(edge));
    const auth = 'reader:access';
    assert.equal((await call(hostname, auth)).status, 502);
    handles.push(
      await reverse({ ...c, target: `tcp://${host}:${app.address().port}` })
    );
    assert.equal((await call('unknown.invalid', auth)).status, 421);
    assert.equal((await call(hostname)).status, 401);
    assert.equal((await call(hostname, 'reader:wrong')).status, 401);
    const response = await call(hostname, auth);
    assert.equal(response.status, 201);
    const { url, method, headers } = JSON.parse(response.body);
    assert.equal(url, '/path?q=1');
    assert.equal(method, 'POST');
    assert.equal(headers.authorization, undefined);
    assert.equal(headers.forwarded, undefined);
    assert.equal(headers['x-forwarded-for'], host);
    assert.equal(headers['x-forwarded-host'], hostname);
    assert.equal(headers['x-forwarded-proto'], 'https');
    const socket = await dial([], endpoint(listen), { ...edge, ca: edge.cert });
    try {
      socket.write(
        `GET / HTTP/1.1\r\nHost: ${hostname}\r\nAuthorization: Basic ${Buffer.from(auth).toString('base64')}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nhello`
      );
      socket.setTimeout(4000, () => socket.destroy());
      const result =
        'HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nhello';
      assert.equal((await take(socket, result.length)).toString(), result);
    } finally {
      socket.destroy();
    }
    console.log(
      'Verified HTTPS access control and WebSocket upgrade through reverse SSH'
    );
  } finally {
    for (const handle of handles.reverse()) {
      handle.close();
      await handle.closed;
    }
    app.close();
  }
}
async function publishUDP(c) {
  const origin = dgram.createSocket('udp4');
  const ports = new Set();
  origin.on('message', (data, peer) => {
    ports.add(peer.port);
    origin.send(data, peer.port, peer.address);
  });
  origin.bind(0, host);
  await once(origin, 'listening');
  const probe = dgram.createSocket('udp4');
  probe.bind(0, host);
  await once(probe, 'listening');
  const bind = probe.address().port;
  await new Promise((resolve) => probe.close(resolve));
  const remote = `udp://${host}:${bind}`;
  const agent = {
    ...c,
    reverse: remote,
    target: `udp://${host}:${origin.address().port}`,
  };
  const relay = await serve({
    ...c,
    reverse: remote,
    target: undefined,
    via: [],
  });
  const clients = [dgram.createSocket('udp4'), dgram.createSocket('udp4')];
  let binding;
  try {
    await assert.rejects(reverse({ ...agent, target }));
    await assert.rejects(
      reverse({ ...c, reverse: remote.replace('udp:', 'tcp:') })
    );
    binding = await reverse(agent);
    await Promise.all(
      clients.map(async (client, i) => {
        const packets = [Buffer.from(`peer-${i}`), Buffer.alloc(36000, i + 1)];
        const received = [];
        await new Promise((resolve, reject) => {
          const timer = setTimeout(
            () => reject(new Error('UDP replies timed out')),
            4000
          );
          client.on('message', (data) => {
            received.push(data);
            if (received.length === packets.length) {
              clearTimeout(timer);
              resolve();
            }
          });
          for (const packet of packets) {
            client.send(packet, bind, host);
          }
        });
        assert.deepEqual(received, packets);
      })
    );
    assert.equal(ports.size, clients.length);
    console.log('Verified reverse UDP peer isolation and packet boundaries');
  } finally {
    for (const client of clients) {
      client.close();
    }
    binding?.close();
    await binding?.closed;
    relay.close();
    origin.close();
  }
}
async function alternateRelays(c) {
  const handles = [];
  const relay = c.listen;
  const targetRelay = `tcp://${host}:${endpoint(relay).port}`;
  const socks = `socks5://${host}:${await port()}`;
  const http = `http://${host}:${await port()}`;
  const remote = `tcp://${host}:${await port()}`;
  const agent = {
    ...c,
    reverse: remote,
    interval: 125,
    via: [[`${relay}bad`], [http, socks, relay]],
  };
  let handle;
  try {
    handles.push(
      await serve({ ...c, reverse: remote, via: [], target: undefined })
    );
    handles.push(
      await serve(normalize({ listen: socks, target: targetRelay }))
    );
    const hop = await serve(
      normalize({ listen: http, target: socks.replace('socks5:', 'tcp:') })
    );
    handles.push(hop);
    const results = await testPaths(agent);
    assert.deepEqual(
      results.map((result) => result.ok),
      [false, true]
    );
    // A health test must leave the relay port free.
    await assert.rejects(send(c, [], remote));
    await assert.rejects(reverse({ ...agent, via: [[http]] }));
    await assert.rejects(reverse({ ...agent, via: [[`${relay}bad`]] }));
    const stalled = net.createServer((socket) => socket.resume());
    stalled.listen(await port(), host);
    await once(stalled, 'listening');
    handles.push(stalled);
    assert.notEqual(stalled.address().port, endpoint(remote).port);
    const abandoned = once(stalled, 'connection').then(
      ([socket]) =>
        new Promise((resolve) => socket.once('close', () => resolve(true)))
    );
    const slow = [`http://${host}:${stalled.address().port}`, relay];
    handle = await reverse({ ...agent, via: [slow, ...agent.via] });
    assert.equal(
      await Promise.race([abandoned, delay(2000, false, { ref: false })]),
      true
    );
    await send(c, [], remote);
    await assert.rejects(reverse(agent)); // An occupied bind must fail.
    await send(c, [], remote);
    const firstPath = `http://${host}:${await port()}`;
    handle.close();
    await handle.closed;
    // Use a separate bind while the previous relay processes the disconnect.
    const next = `tcp://${host}:${await port()}`;
    const second = relay.replace(
      `:${endpoint(relay).port}?`,
      `:${await port()}?`
    );
    const destination = `tcp://${host}:${endpoint(second).port}`;
    handles.push(
      await serve({
        ...c,
        listen: second,
        reverse: next,
        via: [],
        target: undefined,
      })
    );
    const primary = await serve(
      normalize({ listen: firstPath, target: destination })
    );
    handles.push(primary);
    const spare = `socks5://${host}:${await port()}`;
    handle = await reverse({
      ...agent,
      reverse: next,
      via: [
        [firstPath, second],
        [spare, second],
      ],
    });
    await send(c, [], next);
    primary.close();
    await delay(180);
    await assert.rejects(send(c, [], next));
    handles.push(
      await serve(normalize({ listen: spare, target: destination }))
    );
    await waitForReply(c, next);
    console.log(
      'Verified nested reverse route tests and active relay path failover'
    );
  } finally {
    handle?.close();
    await handle?.closed;
    for (const server of handles.reverse()) {
      server.close();
    }
  }
}

async function waitForReply(c, remote) {
  for (let attempt = 0; ; attempt++) {
    await delay(100);
    try {
      await send(c, [], remote);
      return;
    } catch (error) {
      if (attempt === 30) {
        throw error;
      }
    }
  }
}

// Exercise automatic path maintenance without calling refresh or restarting
// the public listener. Neither route may fall back to a direct connection.
async function protocolFailover(c) {
  const listen = `tcp://${host}:${await port()}`;
  const backup = `https://${host}:${await port()}`;
  const cert = dir('cert.pem');
  const relay = { ...c, via: [], reverse: undefined };
  const example = readConfig(
    readFileSync('examples/protocol-failover.lenv', 'utf8')
  );
  assert.deepEqual(
    example.via.map((chain) => chain.map((url) => endpoint(url).type)),
    [['ssh'], ['https']]
  );
  const config = normalize({
    ...example,
    listen,
    target,
    via: [[c.listen], [backup]],
    interval: 150,
    identity: c.identity,
    ca: cert,
  });
  let primary, secondary, gateway;
  async function verify(sshReady, httpsReady) {
    const ready = () => gateway.pool.links.map((link) => link.ok);
    for (let attempt = 0; attempt < 50; attempt++) {
      const [a, b] = ready();
      if (a === sshReady && b === httpsReady) {
        break;
      }
      await delay(100);
    }
    assert.deepEqual(ready(), [sshReady, httpsReady]);
    if (sshReady || httpsReady) {
      await send(c, [], listen);
    } else {
      await assert.rejects(send(c, [], listen));
    }
  }
  try {
    primary = await serve(relay);
    gateway = await serve(config);
    await verify(true, false);
    secondary = await serve(
      normalize({ listen: backup, target, cert, key: dir('key.pem') })
    );
    await verify(true, true);
    primary.close();
    await verify(false, true);
    secondary.close();
    await verify(false, false);
    primary = await serve(relay);
    await verify(true, false);
    console.log(
      'Verified automatic SSH to HTTPS failover, outage and recovery'
    );
  } finally {
    gateway?.close();
    primary?.close();
    secondary?.close();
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
  await publish({ ...c, reverse: `tcp://${host}:${await port()}` });
  await publishUDP(c);
  await alternateRelays(c);
  await protocolFailover(c);
  let gateway = await serve({ ...c, via: [] });
  try {
    await send(c, [listen]);
    await assert.rejects(send(c, [listen.replace('user@', 'other@')]));
    await assert.rejects(send(c, [`${listen}bad`]));
    const handle = await reverse({ ...c, interval: 100 });
    try {
      await send(c, [], remote);
      gateway.close();
      await delay(200);
      gateway = await serve({ ...c, via: [] });
      await waitForReply(c, remote);
      console.log('Verified reverse relay recovery');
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
