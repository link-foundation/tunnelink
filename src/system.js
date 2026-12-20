import { spawn, spawnSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { networkInterfaces, release } from 'node:os';
import { once } from 'node:events';
import net from 'node:net';
import dgram from 'node:dgram';
import { setTimeout as delay } from 'node:timers/promises';
import { endpoint, requireValue, serialize } from './config.js';
import { Pool, probe } from './gateway.js';
import { render, containerArgs } from './adapters.js';
import { singBox } from './vpn.js';

function check(file, args, input) {
  const result = spawnSync(file, args, {
    input,
    encoding: 'utf8',
    timeout: 10000,
    windowsHide: true,
  });
  return result.status === 0 ? result.stdout : null;
}
async function portStatus(host, port, udp = false) {
  const socket = udp
    ? dgram.createSocket(net.isIPv6(host) ? 'udp6' : 'udp4')
    : net.createServer();
  try {
    if (udp) {
      socket.bind(port, host);
    } else {
      socket.listen(port, host);
    }
    await once(socket, 'listening');
    return socket.address().port;
  } catch {
    return false;
  } finally {
    try {
      socket.close();
    } catch {
      /* Already closed. */
    }
  }
}
function routeStatus(value) {
  if (!value) {
    return 'unset';
  }
  const { host } = endpoint(value);
  if (!net.isIP(host)) {
    return 'requires numeric endpoint';
  }
  const route = check('ip', ['route', 'get', host]);
  if (!route) {
    return 'unknown';
  }
  return /\bdev tunnelink\b/.test(route) ? 'tun' : 'other';
}
export async function diagnose(c) {
  const l = endpoint(c.listen);
  const interfaces = Object.values(networkInterfaces()).flat();
  const has = (family) =>
    interfaces.some((i) => !i.internal && i.family === family);
  const resolved =
    check('systemctl', ['is-active', 'systemd-resolved']) !== null;
  const dns = check('resolvectl', ['dns', 'tunnelink']);
  const capabilities = existsSync('/proc/self/status')
    ? readFileSync('/proc/self/status', 'utf8').match(
        /^CapEff:\s*([0-9a-f]+)/m
      )?.[1]
    : null;
  return {
    kernel: release(),
    ipv4: has('IPv4'),
    ipv6: has('IPv6'),
    tun: existsSync('/dev/net/tun'),
    netAdmin: capabilities
      ? Boolean(parseInt(capabilities.slice(-4), 16) & 4096)
      : null,
    resolver: resolved ? 'systemd-resolved' : 'other',
    tunDns: dns === null ? 'unknown' : /\d\.\d|:.*:/.test(dns),
    nftables: check('nft', ['--version']) !== null,
    iptables: check('iptables', ['--version']) !== null,
    portFree: Boolean(await portStatus(l.host, l.port, l.type === 'udp')),
    targetRoute: routeStatus(c.target),
    dnsRoute: routeStatus(c.dns),
    service: check('systemctl', ['is-active', 'tunnelink']) !== null,
  };
}
function childProcess(file, args, input) {
  const child = spawn(file, args, {
    stdio: ['pipe', 'ignore', 'ignore'],
    windowsHide: true,
  });
  child.stdin.on('error', () => {});
  child.stdin.end(input);
  const closed = new Promise((resolve) => {
    child.once('error', () => resolve(-1));
    child.once('close', (code) => resolve(code));
  });
  return { closed, close: () => child.kill(), child };
}
function engineArgs(engine, test) {
  requireValue(['sing-box', 'xray'].includes(engine), 'Unknown VPN engine');
  return engine === 'sing-box'
    ? [test ? 'check' : 'run', '-c', 'stdin']
    : ['run', ...(test ? ['-test'] : []), '-config', 'stdin:'];
}
async function toolProbe(chain, c) {
  const port = await portStatus('127.0.0.1', 0);
  requireValue(port);
  const config = {
    ...c,
    via: [chain],
    listen: `socks5://127.0.0.1:${port}`,
    direct: [],
    domains: [],
  };
  const json =
    c.engine === 'xray'
      ? render(config, 'xray', { privateData: true })
      : JSON.stringify(singBox(config, { tun: false }));
  const proc = childProcess(c.engine, engineArgs(c.engine, false), json);
  try {
    for (let i = 0; i < 30; i++) {
      if (
        await Promise.race([proc.closed.then(() => true), delay(50, false)])
      ) {
        throw new Error('Tool exited');
      }
      if (!(await portStatus('127.0.0.1', port))) {
        return await probe([config.listen], c);
      }
    }
    throw new Error('Listener unavailable');
  } finally {
    proc.close();
    await proc.closed;
  }
}
export function testPaths(c, { adapters } = {}) {
  if (adapters) {
    requireValue(!c.engine && adapters instanceof Map);
    c = { ...c, adapters };
  }
  requireValue(c.target || c.probe, 'Supply a probe');
  return new Pool(
    c,
    ['xray', 'sing-box'].includes(c.engine) ? toolProbe : probe
  ).refresh();
}
export async function runEngine(c) {
  requireValue(
    c.probe &&
      ['http', 'https'].includes(endpoint(c.probe).type) &&
      ['sing-box', 'xray'].includes(c.engine),
    'Supply an HTTP health URL and engine'
  );
  const results = await testPaths(c);
  const ready = results.filter((item) => item.ok).sort((a, b) => a.ms - b.ms);
  requireValue(ready.length, 'All probes failed');
  const via = [...ready, ...results.filter((item) => !item.ok)].map(
    (item) => c.via[item.index]
  );
  const input = render({ ...c, via }, c.engine, { privateData: true });
  requireValue(
    check(c.engine, engineArgs(c.engine, true), input) !== null,
    'Configuration rejected'
  );
  return childProcess(c.engine, engineArgs(c.engine, false), input);
}
export function runContainer(c) {
  return childProcess('docker', containerArgs(c));
}
export function serviceUnit() {
  return `[Unit]
Description=Tunnelink full tunnel
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/tunnelink run --config /etc/tunnelink/service.lenv --engine sing-box
Restart=always
RestartSec=5
UMask=0077
NoNewPrivileges=yes
ProtectHome=yes
ProtectSystem=strict
PrivateTmp=yes
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
`;
}
export async function install(c) {
  requireValue(
    process.platform === 'linux' && process.getuid() === 0,
    'Run install as root on systemd Linux'
  );
  requireValue(
    existsSync('/usr/local/bin/tunnelink') && existsSync('/dev/net/tun'),
    'Check installation path and TUN'
  );
  requireValue(c.probe && ['http', 'https'].includes(endpoint(c.probe).type));
  const configured = { ...c, engine: 'sing-box' };
  const paths = await testPaths(configured);
  requireValue(
    paths.some((p) => p.ok),
    'No healthy paths'
  );
  const input = render(configured, 'sing-box', { privateData: true });
  requireValue(
    check('sing-box', engineArgs('sing-box', true), input) !== null,
    'Configuration rejected'
  );
  mkdirSync('/etc/tunnelink', { recursive: true, mode: 0o700 });
  writeFileSync(
    '/etc/tunnelink/service.lenv',
    serialize(configured, { privateData: true }),
    { flag: 'wx', mode: 0o600 }
  );
  writeFileSync('/etc/systemd/system/tunnelink.service', serviceUnit(), {
    flag: 'wx',
    mode: 0o644,
  });
  for (const args of [
    ['daemon-reload'],
    ['enable', '--now', 'tunnelink'],
    ['is-active', 'tunnelink'],
  ]) {
    requireValue(check('systemctl', args) !== null, 'Failed systemd operation');
  }
  for (let round = 0; round < 30; round++) {
    await delay(500);
    if (networkInterfaces().tunnelink?.length) {
      return diagnose(c);
    }
  }
  throw new Error('Tunnel failed to start');
}
