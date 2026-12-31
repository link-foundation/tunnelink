import { gunzipSync } from 'node:zlib';
import { readFileSync } from 'node:fs';
import { URL } from 'node:url';
import { isIP } from 'node:net';
import ip from 'ipaddr.js';
import { address, endpoint, requireValue, xraySuffix } from './config.js';
import { wireGuard } from './wireguard.js';
import { uuid } from './transport.js';

function bundle(name) {
  return JSON.parse(
    gunzipSync(
      readFileSync(new URL(`./rules/${name}.json.gz`, import.meta.url))
    )
  );
}
export function localRules(c) {
  const cidrs = [];
  for (const rule of c.direct) {
    if (rule === 'geoip:private') {
      cidrs.push(
        '10.0.0.0/8',
        '172.16.0.0/12',
        '192.168.0.0/16',
        '127.0.0.0/8',
        'fc00::/7',
        '::1/128'
      );
    } else if (rule === 'geoip:ru') {
      const { prefixes } = bundle('ru');
      cidrs.push(...prefixes.ipv4, ...prefixes.ipv6);
    } else {
      ip.parseCIDR(rule);
      cidrs.push(rule);
    }
  }
  const rules = cidrs.length ? [{ ip_cidr: cidrs }] : [];
  for (const domain of c.domains) {
    if (['geosite:category-ru', 'geosite:ru'].includes(domain)) {
      rules.push(...bundle('category-ru').rules);
    } else if (domain.startsWith('full:')) {
      rules.push({ domain: [domain.slice(5)] });
    } else if (domain.startsWith('keyword:')) {
      const keyword = domain.slice(8);
      requireValue(/^[a-z0-9._-]+$/i.test(keyword), 'Invalid domain keyword');
      rules.push({ domain_keyword: [keyword] });
    } else {
      requireValue(!domain.includes(':'), 'Unsupported domain group');
      rules.push({ domain_suffix: [domain] });
    }
  }
  return rules;
}

// Decide from the authorized target only. A local DNS lookup here could
// disclose a hostname that the operator intended to resolve at the last hop.
export function nativeRoute(c) {
  const rules = localRules(c);
  const ranges = rules
    .flatMap((r) => r.ip_cidr ?? [])
    .map((value) => ip.parseCIDR(value));
  const canonical = (name) => name.toLowerCase().replace(/\.$/, '');
  const exact = new Set(rules.flatMap((r) => r.domain ?? []).map(canonical));
  const keywords = rules
    .flatMap((r) => r.domain_keyword ?? [])
    .map((s) => s.toLowerCase());
  const suffixes = rules.flatMap((r) => r.domain_suffix ?? []).map(canonical);
  function bypass(host) {
    if (isIP(host)) {
      const addr = ip.process(host);
      return ranges.some(
        ([range, bits]) =>
          range.kind() === addr.kind() && addr.match(range, bits)
      );
    }
    const name = canonical(host);
    return (
      exact.has(name) ||
      keywords.some((keyword) => name.includes(keyword)) ||
      suffixes.some((suffix) =>
        suffix.startsWith('.')
          ? name.endsWith(suffix)
          : name === suffix || name.endsWith(`.${suffix}`)
      )
    );
  }
  return (host) => (!c.via.length || bypass(host) ? 'direct' : 'pool');
}

function security(hop) {
  const { options: o } = hop;
  uuid(hop.user);
  const mode = o.security ?? 'tls';
  requireValue(
    ['none', 'tls', 'reality'].includes(mode),
    'Unsupported VLESS security'
  );
  requireValue(
    !o.type || ['tcp', 'raw', 'ws'].includes(o.type),
    'Unsupported VLESS transport'
  );
  if (mode === 'none') {
    return undefined;
  }
  const tls = { enabled: true, server_name: o.sni ?? hop.host };
  if (mode === 'reality') {
    requireValue(
      o.sni &&
        /^[a-zA-Z0-9_-]{43}$/.test(o.pbk ?? '') &&
        /^(?:[\da-f]{2}){0,8}$/i.test(o.sid ?? ''),
      'Invalid REALITY parameters'
    );
    tls.reality = { enabled: true, public_key: o.pbk, short_id: o.sid ?? '' };
  }
  if (o.fp || tls.reality) {
    tls.utls = { enabled: true, fingerprint: o.fp ?? 'chrome' };
  }
  return tls;
}
function outbound(value, tag, detour) {
  const h = endpoint(value);
  const out = {
    type: h.type,
    server: h.host,
    server_port: h.port,
    tag,
    detour,
  };
  if (h.type === 'vless') {
    const o = h.options;
    return {
      ...out,
      uuid: h.user,
      flow: o.flow,
      tls: security(h),
      transport:
        o.type === 'ws'
          ? {
              type: 'ws',
              path: o.path ?? '/',
              headers: o.host ? { Host: o.host } : undefined,
            }
          : undefined,
    };
  }
  if (h.type === 'https') {
    requireValue(
      h.options.useSystemCA !== 'false',
      'Bundled proxy roots require Xray'
    );
    out.type = 'http';
    out.tls = { enabled: true, server_name: h.options.sni ?? h.host };
  }
  if (h.type === 'socks5') {
    out.type = 'socks';
    out.version = '5';
  }
  requireValue(
    ['socks', 'http', 'ssh'].includes(out.type),
    'Unsupported sing-box hop'
  );
  if (h.type === 'ssh') {
    requireValue(h.options.hostKey, 'sing-box SSH requires hostKey');
    return {
      ...out,
      user: h.user,
      password: h.password,
      host_key: [h.options.hostKey],
    };
  }
  return { ...out, username: h.user, password: h.password };
}
function resolver(c) {
  const dns = endpoint(c.dns ?? 'udp://1.1.1.1:53');
  requireValue(
    ['udp', 'tcp', 'tls', 'https'].includes(dns.type) && isIP(dns.host),
    'Use an IP-address DNS endpoint'
  );
  return {
    type: dns.type,
    server: dns.host,
    server_port: dns.port,
    path: dns.type === 'https' && dns.path !== '/' ? dns.path : undefined,
    tag: 'remote',
    detour: 'pool',
  };
}
export function singBox(c, { tun = true } = {}) {
  const outbounds = [];
  const endpoints = [];
  const tags = c.via.map((chain, i) => {
    let previous;
    for (const [j, value] of chain.entries()) {
      const tag = `path-${i}-${j}`;
      const hop = endpoint(value);
      if (hop.type === 'wireguard') {
        requireValue(chain.length === 1, 'Use one WireGuard peer per path');
        endpoints.push(wireGuard(hop, tag));
      } else {
        outbounds.push(outbound(value, tag, previous));
      }
      previous = tag;
    }
    return previous;
  });
  requireValue(tags.length, 'Missing path');
  const rules = localRules(c);
  const listen = endpoint(c.listen);
  const interfaces = ['172.19.0.1/30'];
  if (c.ipv6) {
    interfaces.push('fdfe:dcba:9876::1/126');
  }
  const inbound = tun
    ? {
        type: 'tun',
        interface_name: 'tunnelink',
        address: interfaces,
        auto_route: true,
        strict_route: true,
        dns_mode: 'hijack',
      }
    : { type: 'mixed', listen: listen.host, listen_port: listen.port };
  const pool = {
    type: 'urltest',
    tag: 'pool',
    outbounds: tags,
    interval: `${c.interval}ms`,
    url: c.probe,
    interrupt_exist_connections: true,
  };
  return {
    inbounds: [inbound],
    endpoints: endpoints.length ? endpoints : undefined,
    outbounds: [...outbounds, pool, { type: 'direct', tag: 'direct' }],
    dns: {
      servers: [resolver(c)],
      strategy: c.ipv6 ? 'prefer_ipv4' : 'ipv4_only',
    },
    route: {
      auto_detect_interface: tun,
      final: 'pool',
      rule_set: rules.length ? [{ type: 'inline', tag: 'local', rules }] : [],
      rules: [
        ...(endpoints.length
          ? [{ inbound: endpoints.map((ep) => ep.tag), action: 'reject' }]
          : []),
        { action: 'sniff' },
        { protocol: 'dns', action: 'hijack-dns' },
        ...(rules.length ? [{ rule_set: 'local', outbound: 'direct' }] : []),
      ],
    },
  };
}
function xrayProxy(h, tag, previous) {
  const secure = h.type === 'https';
  requireValue(
    Object.keys(h.options).every(
      (key) => secure && ['sni', 'useSystemCA'].includes(key)
    ) &&
      [undefined, 'true', 'false'].includes(h.options.useSystemCA) &&
      (!h.path || h.path.split('?')[0] === '/'),
    'Unsupported Xray proxy options'
  );
  return {
    tag,
    protocol: h.type === 'socks5' ? 'socks' : 'http',
    settings: {
      address: h.host,
      port: h.port,
      user: h.user || undefined,
      pass: h.user ? h.password : undefined,
    },
    streamSettings: {
      network: 'tcp',
      security: secure ? 'tls' : 'none',
      tlsSettings: secure
        ? {
            serverName: h.options.sni ?? h.host,
            useSystemCA: h.options.useSystemCA !== 'false',
          }
        : undefined,
      sockopt: previous ? { dialerProxy: previous } : undefined,
    },
  };
}
function xrayHop(value, tag, previous) {
  const h = endpoint(value);
  if (['socks5', 'http', 'https'].includes(h.type)) {
    return xrayProxy(h, tag, previous);
  }
  requireValue(h.type === 'vless');
  const tls = security(h);
  const securityMode = h.options.security ?? 'tls';
  const streamSettings = {
    network: h.options.type ?? 'tcp',
    security: securityMode,
    sockopt: previous ? { dialerProxy: previous } : undefined,
  };
  if (tls?.reality) {
    streamSettings.realitySettings = {
      serverName: tls.server_name,
      fingerprint: tls.utls.fingerprint,
      publicKey: tls.reality.public_key,
      shortId: tls.reality.short_id,
    };
  } else if (tls) {
    streamSettings.tlsSettings = {
      serverName: tls.server_name,
      fingerprint: tls.utls?.fingerprint,
    };
  }
  if (h.options.type === 'ws') {
    streamSettings.wsSettings = {
      path: h.options.path ?? '/',
      host: h.options.host,
    };
  }
  return {
    tag,
    protocol: 'vless',
    settings: {
      vnext: [
        {
          address: h.host,
          port: h.port,
          users: [{ id: h.user, encryption: 'none', flow: h.options.flow }],
        },
      ],
    },
    streamSettings,
  };
}
function xrayPath(chain, i) {
  let previous;
  const hops = chain.map((value, j) => {
    // Only the final hop belongs to the balancer and observatory.
    const tag = j === chain.length - 1 ? `path-${i}` : `hop-${i}-${j}`;
    const hop = xrayHop(value, tag, previous);
    previous = tag;
    return hop;
  });
  // Xray's default outbound must also traverse the entire chain.
  return hops.reverse();
}
function xrayDNS({ type, server, server_port: port, path }) {
  requireValue(type !== 'tls', 'Xray does not support DNS over TLS');
  // The classic resolver takes a numeric address. A UDP URL is treated as a hostname.
  return type === 'udp'
    ? { address: server, port }
    : `${type}://${address(server)}:${port}${path ?? ''}`;
}
export function xray(c) {
  const listen = endpoint(c.listen);
  requireValue(
    ['127.0.0.1', '::1', 'localhost'].includes(listen.host),
    'Xray SOCKS must be loopback'
  );
  requireValue(
    !listen.user,
    'Xray export does not support listener credentials'
  );
  const paths = c.via.flatMap(xrayPath);
  requireValue(paths.length);
  const rules = localRules(c).map((rule) => ({
    type: 'field',
    outboundTag: 'direct',
    ip: rule.ip_cidr,
    domain: rule.ip_cidr
      ? undefined
      : [
          ...(rule.domain ?? []).map((d) => `full:${d}`),
          ...(rule.domain_keyword ?? []).map((d) => `keyword:${d}`),
          ...(rule.domain_suffix ?? []).map(xraySuffix),
        ],
  }));
  const server = resolver(c);
  return {
    inbounds: [
      {
        listen: listen.host,
        port: listen.port,
        protocol: 'socks',
        settings: { udp: true },
      },
    ],
    outbounds: [...paths, { protocol: 'freedom', tag: 'direct' }],
    dns: {
      servers: [xrayDNS(server)],
    },
    observatory: {
      subjectSelector: ['path-'],
      probeURL: c.probe,
      probeInterval: `${c.interval}ms`,
      enableConcurrency: true,
    },
    routing: {
      domainStrategy: 'IPIfNonMatch',
      rules: [
        ...rules,
        { type: 'field', network: 'tcp,udp', balancerTag: 'pool' },
      ],
      balancers: [
        { tag: 'pool', selector: ['path-'], strategy: { type: 'leastPing' } },
      ],
    },
  };
}
