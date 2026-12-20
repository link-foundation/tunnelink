import { spawn, execFileSync } from 'node:child_process';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { setTimeout as delay } from 'node:timers/promises';
import assert from 'node:assert/strict';
import { normalize, render, testPaths } from '../src/tunnelink.js';

import { prepareNetwork, verifyRoutes } from './routing-check.mjs';

const tun = process.argv.includes('--tun');
if (tun) {
  prepareNetwork();
}
await import('./wireguard-check.mjs');
const origin = createServer((req, res) => {
  res.writeHead(204);
  res.end();
});
origin.listen(0, '127.0.0.1');
await once(origin, 'listening');
const inbound = createServer();
inbound.listen(0, '127.0.0.1');
await once(inbound, 'listening');
const port = inbound.address().port;
await new Promise((resolve) => inbound.close(resolve));
const uuid = '11111111-2222-3333-4444-555555555555';
const proc = spawn('sing-box', ['run', '-c', 'stdin'], {
  stdio: ['pipe', 'ignore', 'ignore'],
});
proc.stdin.end(
  JSON.stringify({
    inbounds: [
      {
        type: 'vless',
        listen: '127.0.0.1',
        listen_port: port,
        users: [{ uuid }],
      },
    ],
    outbounds: [{ type: 'direct' }],
  })
);
try {
  await delay(250);
  for (const engine of ['sing-box', 'xray']) {
    const c = normalize({
      engine,
      probe: `http://127.0.0.1:${origin.address().port}`,
      via: [
        `vless://22222222-2222-3333-4444-555555555555@127.0.0.1:${port}?security=none`,
        `vless://${uuid}@127.0.0.1:${port}?security=none`,
      ],
      direct: ['geoip:private', 'geoip:ru'],
      domains: ['geosite:category-ru'],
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
    if (engine === 'sing-box') {
      await verifyRoutes(c, tun);
    }
    console.log(
      `${engine} accepted the configuration and forwarded an HTTP probe`
    );
  }
} finally {
  proc.kill();
  origin.close();
}
