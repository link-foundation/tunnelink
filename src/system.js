import { spawn, spawnSync } from 'node:child_process';
import { performance } from 'node:perf_hooks';
import {
  existsSync,
  readFileSync,
  writeFileSync,
  mkdirSync,
  openSync,
  closeSync,
  unlinkSync,
} from 'node:fs';
import { networkInterfaces, release } from 'node:os';
import { join } from 'node:path';
import { once } from 'node:events';
import net from 'node:net';
import { Resolver } from 'node:dns/promises';
import ip from 'ipaddr.js';
import dgram from 'node:dgram';
import { setTimeout as delay } from 'node:timers/promises';
import { address, endpoint, requireValue, serialize } from './config.js';
import { Pool, probe, testReverse } from './gateway.js';
import { render, containerArgs } from './adapters.js';
import { testOrigins } from './origins.js';
import { webOrigins } from './sites.js';
import { nativeRoute, singBox } from './vpn.js';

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
function routeInterface(host) {
  const route = check('ip', ['route', 'get', host]);
  return route?.match(/(?:^|\s)dev\s+(\S+)/)?.[1];
}
function routeStatus(value) {
  if (!value) {
    return 'unset';
  }
  const { host } = endpoint(value);
  if (!net.isIP(host)) {
    return 'requires numeric endpoint';
  }
  const route = routeInterface(host);
  if (!route) {
    return 'unknown';
  }
  return route === 'tunnelink' ? 'tun' : 'other';
}
async function verifyDns(c) {
  if (!c.dnsCheck && !c.dnsExpected && !c.dnsResolver) {
    return 'unset';
  }
  const family = net.isIP(c.dnsExpected);
  requireValue(
    family && c.dnsCheck && /^[a-z0-9._-]+$/i.test(c.dnsCheck),
    'Supply a DNS check name and expected address'
  );
  const resolver = new Resolver({ timeout: c.timeout, tries: 1 });
  if (c.dnsResolver) {
    const { type, host, port } = endpoint(c.dnsResolver);
    requireValue(
      type === 'udp' && net.isIP(host),
      'Use a numeric UDP resolver for the DNS check'
    );
    resolver.setServers([`${address(host)}:${port}`]);
  }
  try {
    const answers = await resolver.resolve(
      c.dnsCheck,
      family === 4 ? 'A' : 'AAAA'
    );
    const expected = ip.parse(c.dnsExpected).toString();
    return answers.some((v) => ip.parse(v).toString() === expected)
      ? 'matched'
      : 'mismatch';
  } catch {
    return 'failed';
  }
}
function previewRoutes(c) {
  if (
    c.engine ||
    c.reverse ||
    c.hostname ||
    c.site ||
    endpoint(c.listen).type === 'udp'
  ) {
    return undefined;
  }
  const route = nativeRoute(c);
  return [c.target, ...c.destinations]
    .filter(Boolean)
    .map((value) => route(endpoint(value).host));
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
    routeChecks: (c.routeCheck ?? []).map(([expected, host]) => {
      requireValue(net.isIP(host), 'Supply a numeric route address');
      const actual = routeInterface(host);
      return !actual ? 'failed' : actual === expected ? 'matched' : 'mismatch';
    }),
    nativeRoutes: previewRoutes(c),
    targetRoute: routeStatus(c.target),
    dnsRoute: routeStatus(c.dns),
    dnsCheck: await verifyDns(c),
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
async function toolProbe(chain, c, signal) {
  const port = await portStatus('127.0.0.1', 0);
  requireValue(port);
  signal?.throwIfAborted();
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
  signal?.addEventListener('abort', proc.close, { once: true });
  const start = performance.now();
  const deadline = start + c.timeout;
  const exited = proc.closed.then(() => true);
  let phase = 'connecting';
  try {
    // Binding the port to check readiness can prevent the child from binding
    // it. Retry only a refused local connection, never a failed remote probe.
    while (performance.now() < deadline) {
      signal?.throwIfAborted();
      try {
        return await probe([config.listen], c);
      } catch (error) {
        if (error.code !== 'ECONNREFUSED') {
          phase = 'probe';
          throw error;
        }
      }
      const remaining = deadline - performance.now();
      if (remaining <= 0) {
        break;
      }
      if (await Promise.race([exited, delay(Math.min(remaining, 50), false)])) {
        phase = 'exited';
        throw new Error('Tool exited');
      }
    }
    throw new Error('Listener unavailable');
  } catch (error) {
    if (process.env.TUNNELINK_DEBUG === '1' && !signal?.aborted) {
      console.error(
        'VPN check failed',
        phase,
        Math.round(performance.now() - start),
        'ms'
      );
    }
    throw error;
  } finally {
    signal?.removeEventListener('abort', proc.close);
    proc.close();
    await proc.closed;
  }
}
export function testPaths(c, { adapters } = {}) {
  if (adapters) {
    requireValue(!c.engine && adapters instanceof Map);
    c = { ...c, adapters };
  }
  if (c.hostname || c.site) {
    return testOrigins(webOrigins(c, endpoint(c.listen)), c.timeout);
  }
  if (c.reverse && c.via.length) {
    return new Pool(c, testReverse).refresh();
  }
  requireValue(c.target || c.probe, 'Supply a probe');
  const pool = new Pool(
    c,
    ['xray', 'sing-box'].includes(c.engine) ? toolProbe : probe
  );
  requireValue(
    !pool.needsProbe,
    'Supply a separate pool probe for a direct target'
  );
  return pool.refresh();
}
export async function startupPaths(c, check = toolProbe) {
  // The explicit test command waits for every observation. Startup only
  // needs one proven path, with the others still available for recovery.
  const controllers = c.via.map(() => new AbortController());
  const attempts = c.via.map(async (chain, i) => {
    await check(chain, c, controllers[i].signal);
    return i;
  });
  let first;
  try {
    first = await Promise.any(attempts);
  } catch {
    requireValue(false, 'All probes failed');
  } finally {
    for (const controller of controllers) {
      controller.abort();
    }
    await Promise.allSettled(attempts);
  }
  return [c.via[first], ...c.via.filter((_, i) => i !== first)];
}
export async function runEngine(c) {
  requireValue(
    c.probe &&
      ['http', 'https'].includes(endpoint(c.probe).type) &&
      ['sing-box', 'xray'].includes(c.engine),
    'Supply an HTTP health URL and engine'
  );
  const via = await startupPaths(c);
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
  requireValue(
    check('systemctl', ['cat', 'tunnelink.service']) === null,
    'Existing Tunnelink unit found'
  );
  requireValue(
    !networkInterfaces().tunnelink,
    'Tunnel interface already exists'
  );
  return installService(
    configured,
    '/etc',
    (args) => check('systemctl', args) !== null,
    async () => {
      for (let round = 0; round < 30; round++) {
        await delay(500);
        if (networkInterfaces().tunnelink?.length) {
          const status = await diagnose(c);
          requireValue(status.service, 'Service exited');
          return status;
        }
      }
      requireValue(false, 'Tunnel failed to start');
    }
  );
}

// Keep ownership of each newly created file until startup has been verified.
export async function installService(config, etc, systemctl, verify) {
  const created = [];
  let enabling = false;
  function create(path, content, mode) {
    const fd = openSync(join(etc, path), 'wx', mode);
    created.push(join(etc, path));
    try {
      writeFileSync(fd, content);
    } finally {
      closeSync(fd);
    }
  }
  mkdirSync(join(etc, 'tunnelink'), { recursive: true, mode: 0o700 });
  try {
    create(
      'tunnelink/service.lenv',
      serialize(config, { privateData: true }),
      0o600
    );
    create('systemd/system/tunnelink.service', serviceUnit(), 0o644);
    requireValue(systemctl(['daemon-reload']), 'Failed systemd reload');
    enabling = true;
    requireValue(
      systemctl(['enable', '--now', 'tunnelink']),
      'Failed service enablement'
    );
    requireValue(systemctl(['is-active', 'tunnelink']), 'Service is inactive');
    const result = await verify();
    requireValue(
      !config.dnsCheck || result.dnsCheck === 'matched',
      'DNS verification failed'
    );
    requireValue(
      !config.routeCheck ||
        (result.routeChecks?.length === config.routeCheck.length &&
          result.routeChecks.every((value) => value === 'matched')),
      'Route verification failed'
    );
    return result;
  } catch (error) {
    if (enabling) {
      requireValue(
        systemctl(['disable', '--now', 'tunnelink']),
        'Rollback failed. Disable tunnelink manually and inspect the service files'
      );
    }
    for (const file of created.reverse()) {
      unlinkSync(file);
    }
    if (created.length === 2) {
      systemctl(['daemon-reload']);
    }
    throw error;
  }
}
