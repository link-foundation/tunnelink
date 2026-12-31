import { describe, it } from 'test-anywhere';
import assert from 'node:assert/strict';
import net from 'node:net';
import { PassThrough } from 'node:stream';
import dgram from 'node:dgram';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import {
  allowed,
  diagnose,
  normalize,
  readConfig,
  serialize,
  serve,
  render,
  testPaths,
  Pool,
} from '../src/tunnelink.js';
import { endpoint } from '../src/config.js';
import { options } from '../src/cli.js';
import { dial, take } from '../src/transport.js';
import { serviceUnit, startupPaths } from '../src/system.js';

const local = '127.0.0.1';
const privateData = { privateData: true };
const link =
  'vless://11111111-2222-3333-4444-555555555555@vpn.invalid:443?security=reality&sni=site.invalid&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=0123&flow=xtls-rprx-vision';
async function echo() {
  const server = net.createServer((socket) => {
    socket.on('error', () => socket.destroy());
    socket.pipe(socket);
  });
  server.listen(0, local);
  await once(server, 'listening');
  return server;
}
async function free(type = 'tcp') {
  const server = await echo();
  const { port } = server.address();
  await new Promise((resolve) => server.close(resolve));
  return `${type}://${local}:${port}`;
}
async function exchange(socket) {
  try {
    socket.write('hello');
    assert.equal((await take(socket, 5)).toString(), 'hello');
  } finally {
    socket.destroy();
  }
}
describe('tunnelink configuration', () => {
  it('preserves private route checks and rejects hostnames without resolving them', () => {
    const { c } = options([
      'diagnose',
      '--routeCheck',
      'lo,127.0.0.1',
      '--routeCheck',
      'tunnelink,2001:db8::1',
    ]);
    assert.deepEqual(c.routeCheck, [
      ['lo', '127.0.0.1'],
      ['tunnelink', '2001:db8::1'],
    ]);
    assert.deepEqual(normalize(readConfig(serialize(c, privateData))), c);
    assert.doesNotMatch(serialize(c), /tunnelink|2001:db8/);
    assert.match(
      render(c, 'xml', privateData),
      /<interface>lo<\/interface><ip>127.0.0.1<\/ip>/
    );
    for (const row of [
      ['lo'],
      ['lo', 'host.invalid'],
      ['', '::1'],
      ['lo', '::1', '::2'],
    ]) {
      assert.throws(() => normalize({ routeCheck: [row] }), /interface/);
    }
  });
  it('round trips repeated paths, ACLs and nested URI values without sharing credentials', () => {
    const c = normalize({
      via: [[link, 'ssh://user@b:22'], ['http://a:80']],
      target: 'tcp://app:80',
      deny: ['192.0.2.0/24'],
    });
    assert.deepEqual(normalize(readConfig(serialize(c, privateData))), c);
    assert.deepEqual(
      normalize(readConfig(render(c, 'yaml', privateData), 'yaml')),
      c
    );
    assert.ok(render(c, 'xml', privateData).includes('&amp;'));
    for (const tool of ['lenv', 'sing-box', 'json', 'xml', 'yaml', 'xray']) {
      assert.doesNotMatch(
        render(c, tool),
        /111111|site.invalid|vpn.invalid|ssh:|app:/
      );
    }
    assert.throws(() => normalize({ allow: [] }));
    assert.throws(() => normalize({ allow: ['oops'] }));
    assert.throws(() => normalize({ listen: 'tcp://localhost:65536' }));
    assert.throws(() => readConfig('allow: x\nunknown: y'));
    assert.deepEqual(
      options(['test', '--via', 'http://a:80,socks5://b:88', '--via', link]).c
        .via,
      [['http://a:80', 'socks5://b:88'], [link]]
    );
  });
  it('imports VLESS from Xray and migrates legacy DNS and geo rules', () => {
    const x = JSON.parse(
      render(normalize(readConfig(link)), 'xray', privateData)
    );
    x.dns.servers = [{ address: 'udp://192.0.2.1:53' }];
    x.routing.rules.push({
      outboundTag: 'direct',
      geoip: ['private'],
      geosite: ['category-ru'],
    });
    const c = normalize(readConfig(JSON.stringify(x)));
    const config = JSON.parse(render(c, 'sing-box', privateData));
    assert.equal(config.outbounds[0].tls.reality.short_id, '0123');
    assert.equal(config.outbounds[0].flow, 'xtls-rprx-vision');
    assert.equal(config.dns.servers[0].server, '192.0.2.1');
    assert.equal(config.dns.servers[0].detour, 'pool');
    assert.equal(config.route.final, 'pool');
    assert.equal(config.route.rule_set[0].rules.length, 2);
    assert.equal(config.inbounds[0].strict_route, true);
    assert.equal(config.inbounds[0].dns_mode, 'hijack');
    assert.throws(() =>
      render(
        normalize({ via: [link.replace('0123', 'ZZ')] }),
        'sing-box',
        privateData
      )
    );
  });
  it('provides firewall, TLS, system and tool adapters', () => {
    const c = normalize({
      via: ['ssh://user@host:22'],
      target: 'tcp://127.0.0.1:9000',
      listen: 'tls://127.0.0.1:8443',
      key: 'key',
      ca: 'ca',
      cert: 'crt',
      containerPort: 80,
      image: 'example:1',
    });
    for (const [tool, pattern] of Object.entries({
      docker: /127.0.0.1:9000:80/,
      nginx: /ssl_verify_client on/,
      traefik: /RequireAndVerifyClientCert/,
      ssh: /LocalForward/,
      iptables: /--dport 8443 -j DROP/,
    })) {
      assert.match(render(c, tool, privateData), pattern);
    }
    assert.match(serviceUnit(), /Restart=always/);
    assert.match(serviceUnit(), /WantedBy=multi-user.target/);
    assert.equal(allowed(c, '::ffff:127.0.0.1'), true);
    assert.equal(allowed(c, '192.0.2.1'), false);
    assert.equal(allowed({ ...c, deny: ['127.0.0.1/32'] }, local), false);
    assert.throws(() => render({ ...c, ca: undefined }, 'docker', privateData));
  });
  it('matches the shared policy observations', () => {
    for (const line of readFileSync('tests/fixtures/policy.tsv', 'utf8')
      .trim()
      .split(/\r?\n/)) {
      const [allow, deny, source, expected] = line.split('\t');
      assert.equal(
        allowed(normalize({ allow: [allow], deny: [deny] }), source),
        expected === 'allow'
      );
    }
  });
});
describe('native listeners', () => {
  it('refuses credentials on ports without an authentication handshake', async () => {
    for (const kind of ['tcp', 'udp', 'tls']) {
      const listen = (await free(kind)).replace('://', '://user:pass@');
      const target = await free(kind === 'udp' ? 'udp' : 'tcp');
      const c = normalize({ listen, target });
      await assert.rejects(
        serve(c).then((h) => h.close()),
        /credentials/
      );
      await assert.rejects(serve({ ...c, engine: 'rust' }), /credentials/);
    }
    const listen = await free();
    const target = (await free()).replace('://', '://user:pass@');
    await assert.rejects(
      serve(normalize({ listen, target })).then((h) => h.close()),
      /credentials/
    );
  });
  it('consumes fragmented handshakes and preserves pipelined bytes', async () => {
    const input = new PassThrough();
    const result = take(input, 3);
    input.write('a');
    setTimeout(() => input.end('bcd'), 5);
    assert.equal((await result).toString(), 'abc');
    assert.equal((await take(input, 1)).toString(), 'd');
  });
  it('rejects a truncated handshake at EOF', async () => {
    const input = new PassThrough();
    input.end(Buffer.from([0]));
    await assert.rejects(take(input, 2), /Incomplete handshake/);
  });
  it('uses the same custom protocol for probes and application traffic', async () => {
    const server = await echo();
    const hop = `custom://${local}:${server.address().port}`;
    const c = normalize({
      via: [hop],
      target: 'tcp://origin.invalid:80',
      listen: await free(),
    });
    let calls = 0;
    const adapters = new Map([
      [
        'custom',
        async (stream, from, to) => {
          assert.equal(from.type, 'custom');
          assert.equal(to.host, 'origin.invalid');
          await exchangeHandshake(stream);
          calls++;
        },
      ],
    ]);
    async function exchangeHandshake(stream) {
      stream.write('ok');
      assert.equal((await take(stream, 2)).toString(), 'ok');
    }
    try {
      assert.equal((await testPaths(c, { adapters }))[0].ok, true);
      const gateway = await serve(c, { adapters });
      try {
        await exchange(await dial([], endpoint(c.listen), c));
        assert.ok(calls >= 3);
        assert.equal(serialize(c, privateData).includes('adapters'), false);
      } finally {
        gateway.close();
      }
    } finally {
      server.close();
    }
  });
  it('carries real traffic through nested CONNECT and SOCKS with a dead first hop', async () => {
    const server = await echo();
    const target = `tcp://${local}:${server.address().port}`;
    const gateways = [];
    try {
      const socks = await free('socks5');
      gateways.push(await serve(normalize({ listen: socks, target })));
      const http = await free('http');
      gateways.push(
        await serve(normalize({ listen: http, target, destinations: [socks] }))
      );
      const c = normalize({
        listen: await free(),
        target,
        via: [[await free('socks5')], [http, socks]],
        timeout: 1000,
      });
      gateways.push(await serve(c));
      const results = await testPaths(c);
      assert.deepEqual(
        results.map((r) => r.ok),
        [false, true]
      );
      await exchange(await dial([], endpoint(c.listen), c));
      await assert.rejects(dial([http], endpoint('tcp://127.0.0.1:1'), c));
    } finally {
      for (const gateway of gateways.reverse()) {
        gateway.close();
      }
      server.close();
    }
  });
  it('requires configured SOCKS credentials without negotiating down to no-auth', async () => {
    const origin = await echo();
    const publicUrl = await free('socks5');
    const listen = publicUrl.replace('://', '://user:pass@');
    const c = normalize({
      listen,
      target: `tcp://${local}:${origin.address().port}`,
    });
    const gateway = await serve(c);
    try {
      const dest = endpoint(c.target);
      await exchange(await dial([listen], dest, c));
      await assert.rejects(dial([publicUrl], dest, c));
      await assert.rejects(dial([listen.replace('pass', 'wrong')], dest, c));
    } finally {
      gateway.close();
      origin.close();
    }
  });
  it('forwards UDP replies to the originating peer', async () => {
    const origin = dgram.createSocket('udp4');
    const peer = dgram.createSocket('udp4');
    origin.on('message', (data, r) => origin.send(data, r.port, r.address));
    origin.bind(0, local);
    await once(origin, 'listening');
    const listen = await free('udp');
    const gateway = await serve(
      normalize({ listen, target: `udp://${local}:${origin.address().port}` })
    );
    try {
      const reply = once(peer, 'message');
      peer.send(Buffer.from('ping'), endpoint(listen).port, local);
      assert.equal((await reply)[0].toString(), 'ping');
    } finally {
      peer.close();
      origin.close();
      gateway.close();
    }
  });
});
describe('health selection', () => {
  it('cancels the slow engine probe at startup but retains its path for recovery', async () => {
    const c = normalize({
      via: [['http://slow.invalid'], ['http://healthy.invalid']],
    });
    let cancelled = false;
    const pending = startupPaths(c, async (chain, config, signal) => {
      if (chain === config.via[0]) {
        await new Promise((resolve) => {
          const timer = setTimeout(resolve, 300);
          signal?.addEventListener('abort', () => {
            cancelled = true;
            clearTimeout(timer);
            resolve();
          });
        });
        throw new Error('Unreachable');
      }
    });
    assert.deepEqual(await pending, [c.via[1], c.via[0]]);
    assert.equal(cancelled, true);
    await assert.rejects(
      startupPaths(c, async () => {
        throw new Error('down');
      }),
      /All probes failed/
    );
  });
  it('promotes only proven paths before the slow batch finishes', async () => {
    const server = await echo();
    const target = `tcp://${local}:${server.address().port}`;
    const c = normalize({ target, via: [] });
    let fail;
    const pool = new Pool(c, (chain) =>
      chain.length
        ? new Promise((resolve, reject) => {
            fail = reject;
          })
        : Promise.resolve()
    );
    pool.links.unshift({
      chain: ['http://slow.invalid'],
      index: 1,
      failures: 0,
      ok: false,
    });
    try {
      await exchange(await pool.open(endpoint(target)));
      assert.equal(pool.links[0].ok, false);
      fail(new Error('down'));
      await pool.round;
      assert.equal(pool.links[0].failures, 2);
    } finally {
      server.close();
    }
  });
});

describe('web publishing', () => {
  it('refuses cleartext ingress with client certificate policy', async () => {
    const c = normalize({
      listen: await free('http'),
      hostname: local,
      target: await free('http'),
      ca: 'client-ca.pem',
    });
    await assert.rejects(
      serve(c).then((edge) => edge.close()),
      /HTTPS/
    );
  });
  it('refuses stream exports that would discard authentication or change transport', () => {
    const c = normalize({
      listen: 'https://reader:password@localhost',
      target: 'tcp://127.0.0.1:8080',
      key: 'key.pem',
      cert: 'cert.pem',
      via: ['ssh://user@relay:22'],
    });
    for (const tool of ['nginx', 'traefik']) {
      assert.throws(() => render(c, tool, privateData));
      assert.throws(() =>
        render(
          { ...c, listen: 'tcp://localhost:9000', target: 'tls://backend:443' },
          tool,
          privateData
        )
      );
    }
    assert.throws(() =>
      render(
        {
          ...c,
          listen: 'tcp://localhost:9000',
          reverse: 'udp://localhost:9000',
        },
        'ssh',
        privateData
      )
    );
    assert.throws(() =>
      render(
        { ...c, listen: 'tcp://localhost:9000', via: [c.via[0], c.via[0]] },
        'ssh',
        privateData
      )
    );
  });
  it('exports ngrok v3 with the original traffic policy and refuses unsafe translations', () => {
    const c = normalize({
      listen: 'https://127.0.0.1:8443',
      hostname: 'App.Example.org',
      target: 'http://127.0.0.1:3000',
      allow: ['192.0.2.0/24'],
      deny: ['192.0.2.1/32'],
    });
    assert.deepEqual(normalize(readConfig(serialize(c, privateData))), c);
    assert.doesNotMatch(render(c, 'ngrok'), /app\.example\.org|192\.0\.2/);
    const doc = readConfig(render(c, 'ngrok', privateData), 'yaml');
    assert.equal(doc.version, 3);
    const [entry] = doc.endpoints;
    assert.equal(entry.url, 'https://app.example.org');
    assert.equal(entry.upstream.url, c.target);
    assert.deepEqual(entry.traffic_policy.on_http_request[0].actions, [
      {
        type: 'restrict-ips',
        config: { enforce: true, allow: c.allow, deny: c.deny },
      },
    ]);
    assert.throws(() =>
      render({ ...c, ca: 'clients.pem' }, 'ngrok', privateData)
    );
    assert.throws(() => render(c, 'nginx', privateData));
    assert.throws(() => render(c, 'unknown'));
    assert.throws(() => normalize({ listen: 'https://:password@localhost' }));
  });
});
describe('client certificate policy', () => {
  it('retains explicit certificate permissions and refuses lossy exports', () => {
    const id = 'ab'.repeat(32);
    const host = 'one.example.org';
    const { c } = options([
      'serve',
      '--listen',
      'https://127.0.0.1:8443',
      '--site',
      `${host},http://127.0.0.1:3000`,
      '--cert',
      'web.crt',
      '--key',
      'web.key',
      '--ca',
      'ca.crt',
      '--client',
      `${Array(32).fill('AB').join(':')},${host.toUpperCase()}`,
      '--client',
      `${'12'.repeat(32)},${host}`,
    ]);
    assert.deepEqual(c.client, [
      [id, host],
      ['12'.repeat(32), host],
    ]);
    for (const format of ['lenv', 'yaml', 'json']) {
      assert.deepEqual(
        normalize(readConfig(render(c, format, privateData), format)),
        c
      );
    }
    assert.ok(
      render(c, 'xml', privateData).includes(
        `<client><fingerprint>${id}</fingerprint>`
      )
    );
    assert.equal(
      serialize(c)
        .split('\n')
        .filter((row) => row.startsWith('client:'))
        .join('\n'),
      'client: REDACTED REDACTED\nclient: REDACTED REDACTED'
    );
    for (const client of [
      [],
      [[]],
      [[id]],
      [
        [id, host],
        [id, host],
      ],
      [[id, 'other.example.org']],
      [[id.slice(1), host]],
    ]) {
      assert.throws(() => normalize({ ...c, client }));
    }
    for (const override of [
      { ca: '' },
      { engine: 'rust' },
      { listen: 'http://localhost' },
    ]) {
      assert.throws(() => normalize({ ...c, ...override }));
    }
    const stream = normalize({
      listen: 'tls://127.0.0.1:8443',
      target: 'tcp://127.0.0.1:3000',
      cert: 'web.crt',
      key: 'web.key',
      ca: 'ca.crt',
      client: [[id]],
    });
    for (const tool of [
      'nginx',
      'traefik',
      'iptables',
      'ssh',
      'docker',
      'xray',
      'sing-box',
      'caddy',
      'ngrok',
    ]) {
      assert.throws(
        () => render(stream, tool, privateData),
        /client certificate/
      );
    }
  });
});
describe('web routing', () => {
  it('keeps site pairs across flags, native storage and managed HTTPS exports', () => {
    const { c } = options([
      'serve',
      '--listen',
      'https://127.0.0.1:8443',
      '--site',
      'A.example.org,http://127.0.0.1:3000',
      '--site',
      'b.example.org,https://[::1]:4000',
      '--deny',
      '127.0.0.2/32',
    ]);
    assert.equal(c.site[0][0], 'a.example.org');
    for (const format of ['lenv', 'yaml', 'json']) {
      assert.deepEqual(
        normalize(readConfig(render(c, format, privateData), format)),
        c
      );
    }
    assert.ok(
      render(c, 'xml', privateData).includes(
        '<site><hostname>a.example.org</hostname><target>http://127.0.0.1:3000</target></site>'
      )
    );
    const agent = readConfig(render(c, 'ngrok', privateData), 'yaml');
    assert.deepEqual(
      agent.endpoints.map((e) => [e.url, e.upstream.url]),
      c.site.map(([host, url]) => [`https://${host}`, url])
    );
    const out = render(c, 'caddy-local', privateData);
    assert.ok(
      out.includes('local_certs') && out.includes('skip_install_trust')
    );
    assert.ok(
      out.indexOf('respond @blocked 403') >= 0 &&
        out.indexOf('respond @blocked 403') <
          out.indexOf('reverse_proxy @trusted')
    );
    assert.ok(!render(c, 'caddy', privateData).includes('local_certs'));
    const redacted = `listen: REDACTED
allow: REDACTED REDACTED
deny: REDACTED
timeout: REDACTED
interval: REDACTED
ipv6: REDACTED
site: REDACTED REDACTED
site: REDACTED REDACTED
`;
    for (const tool of ['caddy', 'caddy-local', 'ngrok']) {
      assert.equal(render(c, tool), redacted);
    }
    for (const site of [
      [],
      [[]],
      [...c.site, ['A.EXAMPLE.ORG', c.site[0][1]]],
      [['a..org', c.site[0][1]]],
    ]) {
      assert.throws(() => normalize({ ...c, site }));
    }
    for (const extra of [
      { cert: 'cert.pem' },
      { via: [['ssh://example.org']] },
      { site: [['a', 'http://user:pass@localhost']] },
      { site: [['a', 'https://localhost/path']] },
    ]) {
      assert.throws(() => render({ ...c, ...extra }, 'caddy', privateData));
    }
    assert.throws(() => options(['serve', '--watch']));
  });
  it('rejects unauthorized sources before dialing a web origin', async () => {
    const listen = await free('http');
    const c = normalize({
      listen,
      hostname: local,
      target: await free('http'),
      deny: ['127.0.0.1/32'],
    });
    const edge = await serve(c);
    try {
      const result = await fetch(listen);
      assert.equal(result.status, 403);
      await result.text();
    } finally {
      edge.close();
    }
    await assert.rejects(serve({ ...c, via: [['ssh://example.org:22']] }));
  });
});

describe('VPN direct route migration', () => {
  it('identifies direct outbounds by type even when their tags change', () => {
    const c = normalize({
      via: [link],
      direct: ['192.0.2.0/24'],
      domains: ['corp.invalid'],
    });
    for (const engine of ['sing-box', 'xray']) {
      const data = JSON.parse(render(c, engine, privateData));
      const route = data.route ?? data.routing;
      const field = data.route ? 'outbound' : 'outboundTag';
      data.outbounds.at(-1).tag = 'local-network';
      for (const rule of route.rules) {
        if (rule[field] === 'direct') {
          rule[field] = 'local-network';
        }
      }
      const saved = readConfig(JSON.stringify(data));
      assert.deepEqual(saved.direct, c.direct);
      assert.deepEqual(saved.domains, c.domains);
      data.outbounds.at(-1).settings = { redirect: '127.0.0.1:8080' };
      assert.throws(
        () => readConfig(JSON.stringify(data)),
        /outbound settings/
      );
      delete data.outbounds.at(-1).settings;
      data.outbounds.push(
        data.route
          ? { tag: 'direct', type: 'block' }
          : { tag: 'direct', protocol: 'blackhole' }
      );
      route.rules.unshift({ [field]: 'direct', domain: ['blocked.invalid'] });
      assert.throws(() => readConfig(JSON.stringify(data)), /direct tag/);
    }
  });
  it('retains substring, exact name and single-address route semantics', async () => {
    const data = JSON.parse(
      render(normalize({ via: [link] }), 'xray', privateData)
    );
    const direct = { type: 'field', outboundTag: 'direct' };
    data.routing.rules.unshift(
      { ...direct, domain: ['internal-', 'keyword:dept', 'full:one.invalid'] },
      { ...direct, ip: ['192.0.2.4', '2001:db8::7'] }
    );
    const c = normalize(readConfig(JSON.stringify(data)));
    assert.deepEqual(c.direct, ['192.0.2.4/32', '2001:db8::7/128']);
    assert.deepEqual(c.domains, [
      'keyword:internal-',
      'keyword:dept',
      'full:one.invalid',
    ]);
    for (const engine of ['sing-box', 'xray']) {
      const restored = readConfig(render(c, engine, privateData));
      assert.deepEqual(restored.domains, c.domains);
      assert.deepEqual(restored.direct, c.direct);
    }
    const destinations = [
      'myinternal-app.invalid',
      'DEPT.invalid',
      'a.one.invalid',
      'one.invalid',
      '192.0.2.5',
    ].map((host) => `tcp://${host}:443`);
    assert.deepEqual((await diagnose({ ...c, destinations })).nativeRoutes, [
      'direct',
      'direct',
      'pool',
      'direct',
      'pool',
    ]);
    assert.throws(() =>
      render({ ...c, domains: ['keyword:'] }, 'sing-box', privateData)
    );
  });
  it('keeps subdomain-only exceptions distinct across VPN engines', () => {
    const c = normalize({ via: [link], domains: ['.child.invalid'] });
    const xray = render(c, 'xray', privateData);
    const restored = normalize(readConfig(xray));
    assert.deepEqual(restored.domains, c.domains);
    const sing = render(restored, 'sing-box', privateData);
    assert.deepEqual(readConfig(sing).domains, c.domains);
    const profile = JSON.parse(xray);
    profile.routing.rules[0].domain = ['regexp:^.+.child.invalid$'];
    assert.throws(() => readConfig(JSON.stringify(profile)), /expression/);
    assert.throws(() =>
      render({ ...c, domains: ['.child.*'] }, 'xray', privateData)
    );
  });
});

describe('VPN policy migration', () => {
  it('refuses to widen a combined Xray IP and domain exception', () => {
    const data = JSON.parse(
      render(normalize({ via: [link] }), 'xray', privateData)
    );
    const rule = { type: 'field', outboundTag: 'direct' };
    const ip = ['127.0.0.1/32'];
    const domain = ['full:fixture.invalid'];
    data.routing.rules.unshift({ ...rule, ip, domain });
    assert.throws(() => readConfig(JSON.stringify(data)), /IP and domain/);
    data.routing.rules.splice(0, 1, { ...rule, ip }, { ...rule, domain });
    const restored = readConfig(JSON.stringify(data));
    assert.deepEqual(restored.direct, ip);
    assert.deepEqual(restored.domains, domain);
  });
  it('preserves WireGuard client paths and rejects incompatible peer settings', () => {
    const key = Buffer.alloc(32, 7).toString('base64');
    const peer = `wireguard://192.0.2.1:51820?address=10.77.0.2%2F32&privateKey=${key}&publicKey=${key}&allowedIPs=0.0.0.0%2F0&keepalive=20`;
    const c = normalize({ via: [link, peer] });
    const data = JSON.parse(render(c, 'sing-box', privateData));
    assert.deepEqual(data.endpoints[0].peers[0].allowed_ips, ['0.0.0.0/0']);
    assert.equal(data.endpoints[0].peers[0].persistent_keepalive_interval, 20);
    assert.deepEqual(data.route.rules[0], {
      inbound: ['path-1-0'],
      action: 'reject',
    });
    assert.ok(!render(c, 'sing-box').includes(key));
    const migrated = normalize(readConfig(JSON.stringify(data)));
    assert.deepEqual(
      migrated.via.map(([v]) => endpoint(v).type),
      ['vless', 'wireguard']
    );
    assert.throws(() => render(c, 'xray', privateData));
    assert.throws(() =>
      render(normalize({ via: [[peer, link]] }), 'sing-box', privateData)
    );
    assert.throws(() =>
      render(
        normalize({ via: [peer.replace(key, 'invalid')] }),
        'sing-box',
        privateData
      )
    );
    data.endpoints[0].peers.push(data.endpoints[0].peers[0]);
    assert.throws(() => readConfig(JSON.stringify(data)));
  });
  it('keeps ordered detours, IPv6, DNS paths and WebSocket host headers', () => {
    const ws = `${
      link.split('?')[0]
    }?security=tls&type=ws&host=edge.invalid&path=%2Fstream&fp=firefox`;
    const c = normalize({
      via: [[ws, link], [link]],
      ipv6: true,
      dns: 'https://192.0.2.1:8443/query',
    });
    const data = render(c, 'sing-box', privateData);
    const migrated = normalize(readConfig(data));
    assert.deepEqual(
      migrated.via.map((chain) => chain.length),
      [2, 1]
    );
    assert.equal(migrated.ipv6, true);
    assert.equal(migrated.dns, c.dns);
    const [first, second] = migrated.via[0].map(endpoint);
    assert.equal(first.options.host, 'edge.invalid');
    assert.equal(first.options.path, '/stream');
    assert.equal(second.options.security, 'reality');
    const x = JSON.parse(render({ ...c, via: [[ws]] }, 'xray', privateData));
    assert.equal(x.outbounds[0].streamSettings.wsSettings.host, 'edge.invalid');
    assert.equal(
      x.outbounds[0].streamSettings.tlsSettings.fingerprint,
      'firefox'
    );
    x.outbounds[0].settings.vnext[0].users.push({
      id: '22222222-2222-3333-4444-555555555555',
    });
    x.dns.servers = [{ address: '192.0.2.2', port: 5353 }];
    const restored = normalize(readConfig(JSON.stringify(x)));
    assert.equal(restored.via.length, 2);
    assert.equal(restored.dns, 'udp://192.0.2.2:5353');
  });
  it('preserves nested Xray VLESS links and only balances complete paths', () => {
    const next = link.replace('vpn.invalid', 'next.invalid');
    const nested = normalize({ via: [[link, next, link], [link]] });
    const data = JSON.parse(render(nested, 'xray', privateData));
    assert.deepEqual(
      data.outbounds.filter((o) => o.tag.startsWith('path-')).map((o) => o.tag),
      ['path-0', 'path-1']
    );
    assert.equal(
      data.outbounds[0].streamSettings.sockopt.dialerProxy,
      'hop-0-1'
    );
    assert.deepEqual(
      normalize(readConfig(JSON.stringify(data))).via.map((row) =>
        row.map((h) => endpoint(h).host)
      ),
      [['vpn.invalid', 'next.invalid', 'vpn.invalid'], ['vpn.invalid']]
    );
    const middle = data.outbounds.find((o) => o.tag === 'hop-0-1');
    const users = middle.settings.vnext[0].users;
    users.push(users[0]);
    assert.throws(() => readConfig(JSON.stringify(data)), /Ambiguous detour/);
    users.pop();
    data.outbounds[0].streamSettings.sockopt.dialerProxy = 'missing';
    assert.throws(() => readConfig(JSON.stringify(data)), /detour/);
    assert.throws(() =>
      render(
        { ...nested, listen: 'socks5://u:p@127.0.0.1:1080' },
        'xray',
        privateData
      )
    );
  });
  it('refuses cyclic or missing detours and qualified direct exceptions', () => {
    const data = JSON.parse(
      render(normalize({ via: [link] }), 'sing-box', privateData)
    );
    assert.throws(
      () =>
        readConfig(
          JSON.stringify({
            ...data,
            outbounds: [...data.outbounds, data.outbounds[0]],
          })
        ),
      /Duplicate/
    );
    const hop = data.outbounds[0];
    for (const tag of ['bad', hop.tag]) {
      hop.detour = tag;
      assert.throws(() => readConfig(JSON.stringify(data)), /detour/);
    }
    delete hop.detour;
    data.route.rules.push({
      outbound: 'direct',
      port: 80,
      domain_suffix: ['example.org'],
    });
    assert.throws(() => readConfig(JSON.stringify(data)), /constraints/);
  });
});

describe('VPN pool migration', () => {
  it('restores mixed sing-box paths, credentials, order and health settings', () => {
    const socks = 'socks5://test%40name:p%3Ass%2Fword@[::1]:1080';
    const http = 'https://test:pass@proxy.invalid:8443?sni=edge.invalid';
    const ssh =
      'ssh://operator:pass@relay.invalid:22?hostKey=ssh-ed25519%20test%2Bkey';
    const c = normalize({
      via: [[socks, http, link], [ssh], ['http://proxy.invalid:80']],
      probe: 'http://health.invalid/check',
      interval: 2500,
    });
    const data = JSON.parse(render(c, 'sing-box', privateData));
    const pool = data.outbounds.find((o) => o.type === 'urltest');
    pool.tag = data.route.final = 'choices';
    pool.outbounds.reverse();
    pool.interval = '2.5s';
    const saved = normalize(readConfig(JSON.stringify(data)));
    assert.deepEqual(
      saved.via.map((row) => row.map((h) => endpoint(h).type)),
      [['http'], ['ssh'], ['socks5', 'https', 'vless']]
    );
    assert.equal(saved.probe, c.probe);
    assert.equal(saved.interval, c.interval);
    assert.deepEqual(
      normalize(readConfig(serialize(saved, privateData))),
      saved
    );
    const roundTrip = JSON.parse(
      render(
        { ...saved, via: [...saved.via].reverse() },
        'sing-box',
        privateData
      )
    );
    assert.deepEqual(
      roundTrip.outbounds,
      JSON.parse(render(c, 'sing-box', privateData)).outbounds
    );
    assert.doesNotMatch(serialize(saved), /test|pass|invalid/);
  });

  it('never adds unselected or unsupported paths to the migrated pool', () => {
    const c = normalize({ via: [link, link] });
    const data = JSON.parse(render(c, 'sing-box', privateData));
    const pool = data.outbounds.find((o) => o.type === 'urltest');
    for (const tags of [
      ['path-0-0'],
      ['path-0-0', 'absent'],
      ['path-1-0', 'path-1-0'],
    ]) {
      pool.outbounds = tags;
      assert.throws(() => readConfig(JSON.stringify(data)), /pool/);
    }
    pool.outbounds = ['path-0-0', 'path-1-0'];
    data.outbounds[1].type = 'unsupported';
    assert.throws(() => readConfig(JSON.stringify(data)), /pool/);
  });
});
describe('Xray pool migration', () => {
  it('preserves mixed Xray hops in both server formats and refuses lost settings', async () => {
    const socks = 'socks5://test%40name:p%3Ass%2Fword@[::1]:1080';
    const http = 'https://test:pass@proxy.invalid:8443?sni=edge.invalid';
    const c = normalize({
      via: [
        [socks, http, link.replace('&flow=', '&type=tcp&flow=')],
        ['http://plain.invalid'],
      ],
    });
    const data = JSON.parse(render(c, 'xray', privateData));
    const [leaf, middle, first] = data.outbounds;
    assert.equal(leaf.streamSettings.sockopt.dialerProxy, middle.tag);
    assert.equal(middle.streamSettings.sockopt.dialerProxy, first.tag);
    assert.equal(middle.streamSettings.tlsSettings.serverName, 'edge.invalid');
    assert.equal(first.settings.user, 'test@name');
    assert.equal(first.settings.pass, 'p:ss/word');
    assert.doesNotMatch(render(c, 'xray'), /invalid|pass|test/);
    const restored = () => normalize(readConfig(JSON.stringify(data)));
    const original = restored();
    assert.deepEqual(original.via[0].map(endpoint), c.via[0].map(endpoint));
    assert.equal(endpoint(original.via[1][0]).type, 'http');
    const { address, port, user, pass } = first.settings;
    const users = [{ user, pass }];
    first.settings = { servers: [{ address, port, users }] };
    const server = leaf.settings.vnext[0];
    leaf.settings = {
      address: server.address,
      port: server.port,
      ...server.users[0],
    };
    assert.deepEqual(restored(), original);
    users.push(users[0]);
    assert.throws(restored);
    users.pop();
    first.streamSettings.security = 'tls';
    assert.throws(restored);
    first.streamSettings.security = 'none';
    assert.equal(middle.streamSettings.tlsSettings.useSystemCA, true);
    delete middle.streamSettings.tlsSettings.useSystemCA;
    const bundled = restored();
    assert.equal(endpoint(bundled.via[0][1]).options.useSystemCA, 'false');
    const again = JSON.parse(render(bundled, 'xray', privateData));
    assert.equal(
      again.outbounds[1].streamSettings.tlsSettings.useSystemCA,
      false
    );
    assert.throws(() => render(bundled, 'sing-box', privateData), /roots/);
    await assert.rejects(
      dial(bundled.via[0], endpoint('tcp://127.0.0.1:9'), bundled),
      /roots/
    );
    middle.settings.headers = { 'X-Required': 'token' };
    assert.throws(restored);
    delete middle.settings.headers;
    leaf.settings.encryption = 'unsupported';
    assert.throws(restored);
  });
  it('refuses Xray balancers that would add or omit a candidate', () => {
    const data = JSON.parse(
      render(normalize({ via: [link, [link, link]] }), 'xray', privateData)
    );
    const [pool] = data.routing.balancers;
    const restore = () => readConfig(JSON.stringify(data));
    for (const selector of [
      ['path-1'],
      ['hop-', 'path-'],
      ['path-', 'direct'],
    ]) {
      pool.selector = selector;
      assert.throws(restore, /pool/);
    }
    pool.selector = ['path-'];
    data.observatory.subjectSelector = ['path-0'];
    assert.throws(restore, /pool/);
    data.observatory.subjectSelector = ['path-'];
    assert.equal(restore().via.length, 2);
  });
  it('exports a numeric Xray UDP resolver and keeps DNS transport explicit', () => {
    const c = normalize({ via: [link], dns: 'udp://[::1]:5353' });
    const x = render(c, 'xray', privateData);
    assert.deepEqual(JSON.parse(x).dns.servers, [
      { address: '::1', port: 5353 },
    ]);
    assert.equal(readConfig(x).dns, c.dns);
    for (const dns of [
      'tcp://192.0.2.1:5353',
      'https://192.0.2.1:8443/query',
    ]) {
      assert.equal(
        readConfig(render({ ...c, dns }, 'xray', privateData)).dns,
        dns
      );
    }
    const tls = { ...c, dns: 'tls://192.0.2.1:853' };
    assert.throws(() => render(tls, 'xray', privateData), /DNS/);
    assert.equal(readConfig(render(tls, 'sing-box', privateData)).dns, tls.dns);
  });
  it('keeps explicit Xray probe settings through migration', () => {
    const c = normalize({
      via: [link],
      probe: 'https://health.invalid/check',
      interval: 3456,
    });
    const restored = normalize(readConfig(render(c, 'xray', privateData)));
    assert.equal(restored.probe, c.probe);
    assert.equal(restored.interval, c.interval);
    assert.equal(
      readConfig(render(normalize({ via: [link] }), 'xray', privateData)).probe,
      undefined
    );
  });
});

describe('web origin pools', () => {
  it('preserves every origin and refuses partial exports', () => {
    const host = 'app.example.org';
    const a = 'http://127.0.0.1:3000';
    const b = 'http://127.0.0.1:3001';
    const { c } = options([
      'serve',
      '--listen',
      'https://127.0.0.1:8443',
      '--site',
      [host, a, b].join(','),
    ]);
    assert.deepEqual(c.site, [[host, a, b]]);
    for (const format of ['lenv', 'json', 'yaml']) {
      assert.deepEqual(
        normalize(readConfig(render(c, format, privateData), format)),
        c
      );
    }
    assert.ok(
      render(c, 'xml', privateData).includes(
        `<target>${a}</target><target>${b}</target>`
      )
    );
    assert.equal(
      serialize(c)
        .split('\n')
        .find((row) => row.startsWith('site:')),
      'site: REDACTED REDACTED REDACTED'
    );
    const caddy = render(c, 'caddy', privateData);
    assert.ok(caddy.includes(`reverse_proxy @trusted ${a} ${b}`));
    assert.match(caddy, /health_method HEAD/);
    assert.throws(() => render(c, 'ngrok', privateData), /origin/);
    assert.throws(
      () =>
        render(
          { ...c, site: [[host, a, 'https://localhost']] },
          'caddy',
          privateData
        ),
      /scheme/
    );
    assert.throws(
      () => normalize({ ...c, site: [[host, a, `${a}/`]] }),
      /Duplicate/
    );
    assert.throws(() => normalize({ ...c, site: [[host]] }));
  });
});

describe('probe results', () => {
  it('rejects malformed HTTP status codes and unsupported probe schemes', async () => {
    const server = net.createServer((socket) => {
      socket.on('error', () => socket.destroy());
      socket.once('data', () => socket.end('HTTP/1.1 2xx Invalid\r\n\r\n'));
    });
    server.listen(0, local);
    await once(server, 'listening');
    try {
      for (const type of ['http', 'unknown']) {
        const probe = `${type}://${local}:${server.address().port}`;
        const [result] = await testPaths(normalize({ probe }));
        assert.equal(result.ok, false, type);
      }
    } finally {
      server.close();
    }
  });
});

describe('native split routing', () => {
  it('uses direct exceptions after destination authorization, even during a pool outage', async () => {
    const origin = await echo();
    const forbidden = await echo();
    let attempts = 0;
    const offline = net.createServer((socket) => {
      attempts++;
      socket.destroy();
    });
    offline.listen(0, local);
    await once(offline, 'listening');
    const target = `tcp://${local}:${origin.address().port}`;
    const blocked = endpoint(`tcp://${local}:${forbidden.address().port}`);
    const listen = await free('socks5');
    const c = normalize({
      listen,
      target,
      via: [`http://${local}:${offline.address().port}`],
      probe: 'tcp://127.0.0.1:9',
      timeout: 1000,
      direct: ['geoip:private'],
    });
    const gateway = await serve(c);
    const connect = () => dial([listen], endpoint(target), c);
    try {
      assert.equal((await testPaths(c))[0].ok, false);
      await exchange(await connect());
      await assert.rejects(dial([listen], blocked, c));
      const implicit = { ...c };
      delete implicit.probe;
      assert.throws(() => testPaths(implicit), /separate pool probe/);
      await gateway.pool.refresh();
      const before = attempts;
      gateway.reload(implicit);
      await exchange(await connect());
      assert.equal(attempts, before);
      assert.throws(
        () =>
          gateway.reload({
            ...implicit,
            destinations: ['tcp://remote.invalid:80'],
          }),
        /probe/
      );
      assert.throws(() => gateway.reload({ ...c, direct: ['invalid'] }));
      await exchange(await connect());
      gateway.reload({ ...c, direct: ['192.0.2.0/24'] });
      await assert.rejects(connect());
      gateway.reload(c);
      await exchange(await connect());
    } finally {
      gateway.close();
      origin.close();
      forbidden.close();
      offline.close();
    }
  });
  it('previews native routes without resolving or exposing destinations', async () => {
    const c = normalize({
      via: ['http://proxy.invalid'],
      target: 'tcp://[fd00::1]:443',
      direct: ['geoip:private', '192.0.2.0/24'],
      domains: ['corp.invalid', 'full:single.invalid', '.child.invalid'],
      destinations: [
        '192.0.2.9',
        '192.0.3.1',
        'corp.invalid',
        'a.CORP.invalid.',
        'evilcorp.invalid',
        'single.invalid',
        'a.single.invalid',
        'child.invalid',
        'a.child.invalid',
        'localhost',
        '[2001:db8::1]',
      ].map((host) => `tcp://${host}:443`),
    });
    const example = options([
      'diagnose',
      '--config',
      'examples/split-routing.lenv',
    ]).c;
    assert.deepEqual((await diagnose(example)).nativeRoutes, [
      'direct',
      'direct',
      'pool',
    ]);
    const result = await diagnose(c);
    assert.deepEqual(result.nativeRoutes, [
      'direct',
      'direct',
      'pool',
      'direct',
      'direct',
      'pool',
      'direct',
      'pool',
      'pool',
      'direct',
      'pool',
      'pool',
    ]);
    assert.doesNotMatch(JSON.stringify(result), /invalid|fd00|192\.0\.2/);
  });
});
