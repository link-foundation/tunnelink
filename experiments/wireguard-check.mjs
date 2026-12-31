import { execFileSync, spawn } from 'node:child_process';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { createSocket } from 'node:dgram';
import { setTimeout as delay } from 'node:timers/promises';
import { URLSearchParams } from 'node:url';
import assert from 'node:assert/strict';
import { startupPaths } from '../src/system.js';
import { normalize, render, testPaths, readConfig } from '../src/tunnelink.js';

function pair() {
  const keys = execFileSync('sing-box', ['generate', 'wg-keypair'], {
    encoding: 'utf8',
  });
  return {
    privateKey: /PrivateKey:\s+(\S+)/.exec(keys)[1],
    publicKey: /PublicKey:\s+(\S+)/.exec(keys)[1],
  };
}
const client = pair();
const server = pair();
const local = '127.0.0.1';
const socket = createSocket('udp4');
socket.bind(0, local);
await once(socket, 'listening');
const udp = socket.address().port;
await new Promise((resolve) => socket.close(resolve));

let requests = 0;
const origin = createServer((req, res) => {
  requests++;
  res.writeHead(204).end();
});
origin.listen(0, local);
await once(origin, 'listening');
const port = origin.address().port;
// A userspace WireGuard endpoint maps its own virtual address to loopback.
// Expose only this fixture's HTTP port to the freshly generated client key.
const relay = spawn('sing-box', ['run', '-c', 'stdin'], {
  stdio: ['pipe', 'ignore', 'ignore'],
});
const closed = once(relay, 'close');
relay.stdin.on('error', () => {});
relay.stdin.end(
  JSON.stringify({
    endpoints: [
      {
        type: 'wireguard',
        tag: 'peer',
        workers: 1,
        address: ['10.77.0.1/32'],
        private_key: server.privateKey,
        listen_port: udp,
        peers: [
          { public_key: client.publicKey, allowed_ips: ['10.77.0.2/32'] },
        ],
      },
    ],
    outbounds: [{ type: 'direct', tag: 'local' }],
    route: {
      rules: [
        { ip_cidr: ['127.0.0.1/32'], port, outbound: 'local' },
        { action: 'reject' },
      ],
    },
  })
);
try {
  const params = new URLSearchParams({
    privateKey: client.privateKey,
    publicKey: server.publicKey,
    address: '10.77.0.2/32',
    allowedIPs: '10.77.0.1/32',
  });
  const c = normalize({
    engine: 'sing-box',
    probe: `http://10.77.0.1:${port}/`,
    via: [`wireguard://${local}:${udp}?${params}`],
  });
  const json = render(c, 'sing-box', { privateData: true });
  assert.equal(render(c, 'sing-box').includes('privateKey'), false);
  const migrated = render(normalize(readConfig(json)), 'sing-box', {
    privateData: true,
  });
  assert.ok(
    JSON.stringify(JSON.parse(migrated).endpoints) ===
      JSON.stringify(JSON.parse(json).endpoints)
  );
  execFileSync('sing-box', ['check', '-c', 'stdin'], {
    input: json,
    stdio: ['pipe', 'ignore', 'ignore'],
  });
  await delay(250);
  assert.equal(relay.exitCode, null);
  const [result] = await testPaths(c);
  assert.equal(result.ok, true);
  assert.ok(requests > 0);
  console.log('Verified HTTP through two userspace WireGuard peers');
  params.set('publicKey', pair().publicKey);
  const stale = [`wireguard://${local}:${udp}?${params}`];
  const ordered = await startupPaths({ ...c, via: [stale, c.via[0]] });
  assert.ok(ordered[0] === c.via[0] && ordered[1] === stale);
  console.log('Verified engine startup with an unresponsive first peer');
} finally {
  relay.kill();
  await closed;
  origin.close();
}
