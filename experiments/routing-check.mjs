// Run only in the disposable network namespace created by linux-check.sh.
import assert from 'node:assert/strict';
import { networkInterfaces } from 'node:os';
import { readlinkSync } from 'node:fs';
import { execFileSync, spawnSync, execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import dgram from 'node:dgram';
import { once } from 'node:events';
import { setTimeout as delay } from 'node:timers/promises';
import { diagnose, render, runEngine } from '../src/tunnelink.js';

export function prepareNetwork() {
  assert.ok(process.env.HOST_NETNS);
  assert.notEqual(readlinkSync('/proc/self/ns/net'), process.env.HOST_NETNS);
  assert.deepEqual(Object.keys(networkInterfaces()), ['lo']);
  const ip = (...args) => execFileSync('ip', args);
  ip('link', 'add', 'fixture0', 'type', 'dummy');
  ip('addr', 'add', '198.51.100.1/24', 'dev', 'fixture0');
  ip('link', 'set', 'fixture0', 'up');
  ip('route', 'add', 'default', 'dev', 'fixture0');
}

// Route a local DNS client into Xray's built-in resolver. Keep the generated
// upstream DNS server and VLESS path unchanged. No system DNS changes.
async function xrayDns(c) {
  const listener = dgram.createSocket('udp4');
  listener.bind(0, '127.0.0.1');
  await once(listener, 'listening');
  const { port } = listener.address();
  await new Promise((resolve) => listener.close(resolve));
  const data = JSON.parse(
    render({ ...c, via: [c.via.at(-1)] }, 'xray', { privateData: true })
  );
  data.inbounds = [
    {
      tag: 'lookup',
      protocol: 'dokodemo-door',
      listen: '127.0.0.1',
      port,
      settings: { address: '192.0.2.53', port: 53, network: 'udp' },
    },
  ];
  data.outbounds.push({ tag: 'resolver', protocol: 'dns' });
  data.routing.rules.unshift({
    type: 'field',
    inboundTag: ['lookup'],
    outboundTag: 'resolver',
  });
  const child = spawn('xray', ['run', '-config', 'stdin:'], {
    stdio: ['pipe', 'ignore', 'ignore'],
  });
  const closed = once(child, 'close');
  child.stdin.on('error', () => {});
  child.stdin.end(JSON.stringify(data));
  try {
    const check = {
      ...c,
      dnsResolver: `udp://127.0.0.1:${port}`,
      timeout: 1000,
    };
    let result;
    for (let i = 0; i < 5; i++) {
      await delay(100);
      assert.equal(child.exitCode, null);
      result = await diagnose(check);
      if (result.dnsCheck === 'matched') {
        break;
      }
    }
    assert.equal(result.dnsCheck, 'matched');
  } finally {
    child.kill();
    await closed;
  }
}

export async function verifyRoutes(config, tun) {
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
    dnsCheck: 'fixture.invalid',
    dnsExpected: '192.0.2.9',
    dnsResolver: `udp://127.0.0.1:${dns.address().port}`,
    direct: [],
    domains: [],
  };
  let handle;
  try {
    const check = await diagnose(c);
    assert.equal(check.dnsCheck, 'matched');
    assert.doesNotMatch(JSON.stringify(check), /fixture.invalid|192\.0\.2/);
    assert.equal(
      (await diagnose({ ...c, dnsExpected: '192.0.2.10' })).dnsCheck,
      'mismatch'
    );
    const cli = (expected) =>
      promisify(execFile)(process.execPath, [
        'bin/tunnelink.js',
        'diagnose',
        '--dnsCheck',
        c.dnsCheck,
        '--dnsResolver',
        c.dnsResolver,
        '--dnsExpected',
        expected,
      ]);
    assert.equal(
      JSON.parse((await cli(c.dnsExpected)).stdout).dnsCheck,
      'matched'
    );
    await assert.rejects(
      cli('192.0.2.10'),
      (error) =>
        error.code === 1 && JSON.parse(error.stdout).dnsCheck === 'mismatch'
    );
    console.log('Verified DNS match, mismatch and redaction');
    const before = queries;
    await xrayDns(c);
    assert.ok(queries > before);
    console.log('Verified Xray UDP resolver address and port through VLESS');
    if (!tun) {
      return;
    }
    queries = 0;
    // There is no reachable network or DNS service at this documentation IP.
    c.dnsResolver = 'udp://192.0.2.53:53';
    c.routeCheck = [
      ['lo', '127.0.0.1'],
      ['tunnelink', '192.0.2.1'],
    ];
    await assert.rejects(
      promisify(execFile)(process.execPath, [
        'bin/tunnelink.js',
        'diagnose',
        '--routeCheck',
        'tunnelink,192.0.2.1',
      ]),
      (error) =>
        error.code === 1 &&
        JSON.parse(error.stdout).routeChecks[0] === 'mismatch'
    );
    handle = await runEngine(c);
    for (let i = 0; i < 60 && !networkInterfaces().tunnelink; i++) {
      if (handle.child.exitCode !== null) {
        break;
      }
      await delay(100);
    }
    if (!networkInterfaces().tunnelink && handle.child.exitCode !== null) {
      // Only replay this synthetic, offline fixture to surface a startup error.
      const trace = spawnSync('sing-box', ['run', '-c', 'stdin'], {
        input: render(c, 'sing-box', { privateData: true }),
        timeout: 3000,
        encoding: 'utf8',
      });
      console.error(trace.stderr?.slice(-1000));
    }
    assert.ok(networkInterfaces().tunnelink, 'TUN failed to start');
    const status = await diagnose(c);
    assert.equal(status.targetRoute, 'tun');
    assert.deepEqual(status.routeChecks, ['matched', 'matched']);
    assert.doesNotMatch(JSON.stringify(status), /192\.0\.2|127\.0\.0/);
    assert.equal(status.dnsCheck, 'matched');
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
