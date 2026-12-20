// Run only in the disposable network namespace created by linux-check.sh.
import assert from 'node:assert/strict';
import { networkInterfaces } from 'node:os';
import { readlinkSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import dgram from 'node:dgram';
import { Resolver } from 'node:dns/promises';
import { once } from 'node:events';
import { setTimeout as delay } from 'node:timers/promises';
import { diagnose, runEngine } from '../src/tunnelink.js';

export async function verifyRoutes(config) {
  assert.ok(process.env.HOST_NETNS);
  assert.notEqual(readlinkSync('/proc/self/ns/net'), process.env.HOST_NETNS);
  assert.deepEqual(Object.keys(networkInterfaces()), ['lo']);
  const ip = (...args) => execFileSync('ip', args);
  ip('link', 'add', 'fixture0', 'type', 'dummy');
  ip('addr', 'add', '198.51.100.1/24', 'dev', 'fixture0');
  ip('link', 'set', 'fixture0', 'up');
  ip('route', 'add', 'default', 'dev', 'fixture0');

  const dns = dgram.createSocket('udp4');
  dns.bind(0, '127.0.0.1');
  await once(dns, 'listening');
  let queries = 0;
  dns.on('message', (packet, sender) => {
    const end = packet.indexOf(0, 12) + 5;
    const answer = Buffer.concat([
      packet.subarray(0, 2),
      Buffer.from('81800001000100000000', 'hex'),
      packet.subarray(12, end),
      Buffer.from('c00c000100010000003c0004c0000209', 'hex'),
    ]);
    queries++;
    dns.send(answer, sender.port, sender.address);
  });
  const c = {
    ...config,
    dns: `udp://127.0.0.1:${dns.address().port}`,
    target: 'tcp://192.0.2.1:8080',
    direct: [],
    domains: [],
  };
  let handle;
  try {
    handle = await runEngine(c);
    for (let i = 0; i < 60 && !networkInterfaces().tunnelink; i++) {
      await delay(100);
    }
    assert.ok(networkInterfaces().tunnelink, 'TUN failed to start');
    const status = await diagnose(c);
    assert.equal(status.targetRoute, 'tun');
    const resolver = new Resolver({ timeout: 2000, tries: 2 });
    // There is no reachable network or DNS service at this documentation IP.
    resolver.setServers(['192.0.2.53']);
    assert.deepEqual(await resolver.resolve4('fixture.invalid'), ['192.0.2.9']);
    assert.ok(queries > 0);
    console.log(
      'Verified TUN route and intercepted DNS against a private responder'
    );
  } finally {
    handle?.close();
    await handle?.closed;
    dns.close();
  }
}
