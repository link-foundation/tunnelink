import { execFileSync } from 'node:child_process';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { once } from 'node:events';
import http from 'node:http';
import https from 'node:https';
import { X509Certificate } from 'node:crypto';
import { normalize, serve } from '../src/tunnelink.js';
import { endpoint } from '../src/config.js';
import { dial, take } from '../src/transport.js';

function issue(dir, name, serial) {
  const key = dir(`${name}.key`);
  const cert = dir(`${name}.crt`);
  const csr = dir(`${name}.csr`);
  const openssl = (...args) =>
    execFileSync('openssl', args, { stdio: 'ignore' });
  openssl(
    'req',
    '-new',
    '-newkey',
    'ec',
    '-pkeyopt',
    'ec_paramgen_curve:prime256v1',
    '-nodes',
    '-subj',
    `/CN=${name}`,
    '-keyout',
    key,
    '-out',
    csr
  );
  openssl(
    'x509',
    '-req',
    '-in',
    csr,
    '-CA',
    dir('cert.pem'),
    '-CAkey',
    dir('key.pem'),
    '-set_serial',
    String(serial),
    '-days',
    '1',
    '-out',
    cert
  );
  const fingerprint = new X509Certificate(readFileSync(cert)).fingerprint256;
  return { key, cert, fingerprint };
}

export async function checkClients(dir, port, target) {
  const alice = issue(dir, 'alice', 101);
  const bob = issue(dir, 'bob', 102);
  const host = '127.0.0.1';
  const base = {
    key: dir('key.pem'),
    cert: dir('cert.pem'),
    ca: dir('cert.pem'),
  };
  const client = (person) => ({
    ...base,
    cert: person.cert,
    key: person.key,
    timeout: 2000,
  });
  const listen = `tls://${host}:${await port()}`;
  const gateway = await serve(
    normalize({ ...base, listen, target, client: [[alice.fingerprint]] })
  );
  async function exchange(person) {
    const socket = await dial([], endpoint(listen), client(person));
    try {
      socket.setTimeout(3000, () => socket.destroy());
      socket.write('test');
      assert.equal((await take(socket, 4)).toString(), 'test');
    } finally {
      socket.destroy();
    }
  }
  try {
    await exchange(alice);
    await assert.rejects(exchange(bob));
    gateway.reload({ ...base, listen, target, client: [[bob.fingerprint]] });
    await assert.rejects(exchange(alice));
    await exchange(bob);
  } finally {
    gateway.close();
  }

  let hits = 0;
  const app = http.createServer((req, res) => {
    hits++;
    res.writeHead(204).end();
  });
  app.listen(0, host);
  await once(app, 'listening');
  let edge;
  try {
    const n = await port();
    const a = 'one.example.org';
    const b = 'two.example.org';
    const url = `http://${host}:${app.address().port}`;
    const c = normalize({
      ...base,
      listen: `https://${host}:${n}`,
      site: [
        [a, url],
        [b, url],
      ],
      client: [
        [alice.fingerprint, a],
        [bob.fingerprint, b],
      ],
    });
    edge = await serve(c);
    function call(person, name, upgrade = false) {
      return new Promise((resolve, reject) => {
        const req = https.request(
          {
            host,
            port: n,
            agent: false,
            servername: 'localhost',
            ca: readFileSync(base.ca),
            key: readFileSync(person.key),
            cert: readFileSync(person.cert),
            headers: {
              host: name,
              ...(upgrade
                ? { connection: 'Upgrade', upgrade: 'websocket' }
                : {}),
            },
          },
          (res) => {
            res.resume();
            resolve(res.statusCode);
          }
        );
        req.setTimeout(3000, () => req.destroy());
        req.on('error', reject);
        req.end();
      });
    }
    assert.equal(await call(alice, `${a.toUpperCase()}:${n}`), 204);
    assert.equal(await call(bob, b), 204);
    assert.equal(await call(alice, b), 403);
    assert.equal(await call(bob, a, true), 403);
    assert.equal(hits, 2);
    const unpinned = { ...c };
    delete unpinned.client;
    assert.throws(() => edge.reload(unpinned));
    assert.throws(() =>
      edge.reload({ ...c, client: [[bob.fingerprint, 'unknown.example.org']] })
    );
    assert.equal(await call(bob, a), 403);
    edge.reload({ ...c, client: [[bob.fingerprint, a, b]] });
    assert.equal(await call(alice, a), 403);
    assert.equal(await call(bob, a), 204);
    assert.equal(hits, 3);
    console.log(
      'Verified client certificate isolation, upgrade refusal and revocation'
    );
  } finally {
    edge?.close();
    app.close();
  }
}
