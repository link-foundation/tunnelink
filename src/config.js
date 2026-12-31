import { wireGuardLink } from './wireguard.js';
import { Parser, escapeReference } from 'links-notation';
import { parse } from 'yaml';
import ip from 'ipaddr.js';
import { URL } from 'node:url';
import { isIP } from 'node:net';

export const lists = [
  'allow',
  'deny',
  'via',
  'site',
  'client',
  'direct',
  'domains',
  'destinations',
  'routeCheck',
];
export const grouped = ['via', 'site', 'client', 'routeCheck'];
export const fields = [
  'listen',
  'hostname',
  'target',
  'probe',
  'reverse',
  'dns',
  'dnsCheck',
  'dnsExpected',
  'dnsResolver',
  'cert',
  'key',
  'ca',
  'identity',
  'clientKey',
  'ipv6',
  'interval',
  'timeout',
  'image',
  'containerPort',
  'engine',
  ...lists,
];
// Only static guidance may cross the CLI redaction boundary.
export class ConfigurationError extends Error {}
export function requireValue(ok, message = 'Invalid configuration') {
  if (!ok) {
    throw new ConfigurationError(message);
  }
}
export function bounded(value, max = 65535) {
  const n = Number(value);
  requireValue(
    Number.isInteger(n) && n > 0 && n <= max,
    'Number outside allowed range'
  );
  return n;
}
export const address = (host) => (isIP(host) === 6 ? `[${host}]` : host);
const defaults = {
  http: 80,
  https: 443,
  ssh: 22,
  socks5: 1080,
  vless: 443,
  tls: 443,
  udp: 53,
};
export function endpoint(value) {
  const url = new URL(value);
  const type = url.protocol.slice(0, -1);
  const host = url.hostname.replace(/^\[|\]$/g, '');
  requireValue(
    /^[a-z0-9._:-]+$/i.test(host) &&
      !host.startsWith('-') &&
      (!host.includes(':') || isIP(host) === 6),
    'Invalid host'
  );
  const port = bounded(url.port || defaults[type]);
  requireValue(
    !url.password || url.username,
    'Supply a username with the password'
  );
  const options = Object.fromEntries(url.searchParams);
  return {
    type,
    path: url.pathname + url.search,
    host,
    port,
    options,
    user: decodeURIComponent(url.username),
    password: decodeURIComponent(url.password),
  };
}
export function allowed(config, source) {
  const peer = ip.process(source);
  const match = (rule) => {
    const [range, bits] = ip.parseCIDR(rule);
    return range.kind() === peer.kind() && peer.match(range, bits);
  };
  return !config.deny.some(match) && config.allow.some(match);
}

function fromLinks(text) {
  const data = Object.create(null);
  for (const { id, values } of new Parser({
    maxDepth: 16,
    comments: true,
  }).parse(text)) {
    requireValue(
      fields.includes(id) &&
        values.length &&
        values.every((v) => !v.values.length),
      'Expected named flat links'
    );
    const entries = values.map((v) => v.id);
    if (lists.includes(id)) {
      (data[id] ??= []).push(...(grouped.includes(id) ? [entries] : entries));
    } else {
      requireValue(
        !Object.hasOwn(data, id) && entries.length === 1,
        'Duplicate or ambiguous field'
      );
      data[id] = entries[0];
    }
  }
  return data;
}

function xrayOptions(stream = {}) {
  const settings = stream.realitySettings ?? stream.tlsSettings ?? {};
  return {
    security: stream.security ?? 'none',
    sni: settings.serverName,
    fp: settings.fingerprint,
    pbk: settings.publicKey ?? settings.password,
    sid: settings.shortId,
    type: stream.network,
    path: stream.wsSettings?.path,
    host: stream.wsSettings?.host ?? stream.wsSettings?.headers?.Host,
  };
}
function singOptions({ tls = {}, transport = {} }) {
  const { reality = {}, utls = {} } = tls;
  return {
    security: reality.enabled ? 'reality' : tls.enabled ? 'tls' : 'none',
    sni: tls.server_name,
    fp: utls.fingerprint,
    pbk: reality.public_key,
    sid: reality.short_id,
    type: transport.type,
    path: transport.path,
    host: transport.headers?.Host ?? transport.headers?.host,
  };
}
function vlessLink(out, server = out, user = out) {
  const xray = out.protocol === 'vless';
  const link = new URL(
    `vless://${user.id ?? user.uuid}@${address(server.address ?? server.server)}:${server.port ?? server.server_port}`
  );
  const opts = xray ? xrayOptions(out.streamSettings) : singOptions(out);
  opts.flow = user.flow;
  for (const [key, value] of Object.entries(opts)) {
    if (value) {
      link.searchParams.set(key, value);
    }
  }
  return link.href;
}
function onlyKeys(obj, keys) {
  return Object.keys(obj).every((key) => keys.includes(key));
}
function xrayProxyStream(type, stream = {}) {
  const tls = stream.security === 'tls';
  requireValue(
    onlyKeys(stream, ['network', 'security', 'tlsSettings', 'sockopt']) &&
      onlyKeys(stream.sockopt ?? {}, ['dialerProxy']) &&
      ['tcp', 'raw', undefined].includes(stream.network) &&
      (tls ? type === 'http' : [undefined, 'none'].includes(stream.security)) &&
      (!stream.tlsSettings ||
        (tls &&
          onlyKeys(stream.tlsSettings, ['serverName', 'useSystemCA']) &&
          [true, false, undefined].includes(stream.tlsSettings.useSystemCA))),
    'Unsupported Xray proxy settings'
  );
  return tls
    ? { tls: { enabled: true, server_name: stream.tlsSettings?.serverName } }
    : {};
}
function xrayServer(settings) {
  const flat = settings.address !== undefined;
  const servers = flat ? [settings] : settings.servers;
  requireValue(
    Array.isArray(servers) &&
      servers.length === 1 &&
      (flat || onlyKeys(settings, ['servers'])),
    'Unsupported Xray proxy settings'
  );
  const [server] = servers;
  const users = flat ? [server] : (server.users ?? []);
  const auth = ['user', 'pass', 'level', 'email'];
  requireValue(
    onlyKeys(server, ['address', 'port', ...(flat ? auth : ['users'])]) &&
      Array.isArray(users) &&
      users.length <= 1 &&
      (flat || !users.length || onlyKeys(users[0], auth)),
    'Ambiguous Xray proxy server or user'
  );
  const { user, pass } = users[0] ?? {};
  requireValue(!pass || user, 'Supply a proxy username');
  return {
    server: server.address,
    server_port: server.port,
    username: user,
    password: pass,
  };
}
function xrayProxy({ settings, streamSettings, protocol: type }) {
  const link = proxyLink({
    type,
    ...xrayServer(settings),
    ...xrayProxyStream(type, streamSettings),
  });
  if (
    streamSettings?.security !== 'tls' ||
    streamSettings.tlsSettings?.useSystemCA
  ) {
    return link;
  }
  // Xray defaults to bundled trust. Never silently enable additional roots.
  const uri = new URL(link);
  uri.searchParams.set('useSystemCA', 'false');
  return uri.href;
}
function xrayLinks(out) {
  requireValue(!out.proxySettings, 'Unsupported Xray proxy settings');
  const detour = out.streamSettings?.sockopt?.dialerProxy;
  const path = { tag: out.tag, detour };
  if (out.protocol !== 'vless') {
    return [{ ...path, link: xrayProxy(out) }];
  }
  const { settings } = out;
  const servers =
    settings.address === undefined
      ? settings.vnext
      : [{ ...settings, users: [settings] }];
  requireValue(
    !settings.address || !settings.vnext,
    'Ambiguous Xray VLESS server'
  );
  return servers.flatMap((server) =>
    server.users.map((user) => {
      requireValue(
        !user.reverse && (!user.encryption || user.encryption === 'none'),
        'Unsupported Xray VLESS user settings'
      );
      return { ...path, link: vlessLink(out, server, user) };
    })
  );
}
function validateProxy(out) {
  const { type, tls } = out;
  const common = ['type', 'server', 'server_port', 'tag', 'detour', 'password'];
  const extra = {
    socks: ['username', 'version'],
    http: ['username', 'tls'],
    ssh: ['user', 'host_key'],
  }[type];
  requireValue(
    Object.keys(out).every((k) => common.includes(k) || extra.includes(k)) &&
      (!tls ||
        Object.keys(tls).every((k) =>
          ['enabled', 'server_name'].includes(k)
        )) &&
      (type !== 'socks' || String(out.version ?? '5') === '5'),
    'Unsupported proxy settings'
  );
}
function proxyLink(out) {
  validateProxy(out);
  const { type, server, server_port: port, tls } = out;
  requireValue(
    typeof server === 'string' && /^[a-z0-9._:-]+$/i.test(server),
    'Invalid proxy server'
  );
  const scheme = {
    socks: 'socks5',
    http: tls?.enabled ? 'https' : 'http',
    ssh: 'ssh',
  }[type];
  const link = new URL(`${scheme}://${address(server)}:${bounded(port)}`);
  if (type === 'ssh') {
    const keys = [out.host_key].flat();
    requireValue(
      out.user && keys.length === 1 && keys[0],
      'Supply one SSH host key and a user'
    );
    link.searchParams.set('hostKey', keys[0]);
  }
  if (tls?.enabled && tls.server_name) {
    link.searchParams.set('sni', tls.server_name);
  }
  link.username = encodeURIComponent(out.username ?? out.user ?? '');
  link.password = encodeURIComponent(out.password ?? '');
  return link.href;
}
function importPaths(profile, pool) {
  const { outbounds = [], endpoints = [] } = profile;
  const tags = [...outbounds, ...endpoints].map((o) => o.tag).filter(Boolean);
  requireValue(new Set(tags).size === tags.length, 'Duplicate outbound tag');
  const links = new Map();
  const candidates = endpoints
    .filter((e) => e.type === 'wireguard')
    .map((e) => ({ tag: e.tag, link: wireGuardLink(e) }));
  for (const out of outbounds) {
    if (['vless', 'socks', 'http'].includes(out.protocol)) {
      candidates.push(...xrayLinks(out));
    } else if (['vless', 'http', 'socks', 'ssh'].includes(out.type)) {
      candidates.push({
        tag: out.tag,
        detour: out.detour,
        link: out.type === 'vless' ? vlessLink(out) : proxyLink(out),
      });
    }
  }
  const parents = new Set(candidates.map((o) => o.detour).filter(Boolean));
  requireValue(
    !endpoints.some((o) => parents.has(o.tag)),
    'Unsupported WireGuard detour'
  );
  for (const candidate of candidates) {
    if (parents.has(candidate.tag)) {
      requireValue(
        !links.has(candidate.tag),
        'Ambiguous detour through multiple servers or users'
      );
      links.set(candidate.tag, candidate);
    }
  }
  const leaves = candidates.filter((o) => !parents.has(o.tag));
  const paths = orderPaths(pool, leaves, candidates.length, links);
  if (profile.routing?.balancers?.length) {
    checkXrayPool(profile, leaves);
  }
  return paths;
}
// Xray selectors are prefixes. Selecting a detour separately could let a
// request leave the chain early. Never add candidates excluded by the source.
function checkXrayPool({ routing, observatory, outbounds }, leaves) {
  const [pool] = routing.balancers;
  const paths = new Set(leaves.map((o) => o.tag));
  const matches = (selectors) =>
    Array.isArray(selectors) &&
    selectors.length &&
    selectors.every((prefix) => typeof prefix === 'string') &&
    outbounds.every(
      ({ tag }) =>
        paths.has(tag) === selectors.some((prefix) => tag?.startsWith(prefix))
    );
  requireValue(
    routing.balancers.length === 1 &&
      pool.tag &&
      leaves.every((o) => o.tag) &&
      !pool.fallbackTag &&
      matches(pool.selector) &&
      (!observatory || matches(observatory.subjectSelector)) &&
      (routing.rules ?? []).every(
        (rule) => !rule.balancerTag || rule.balancerTag === pool.tag
      ),
    'Cannot preserve Xray pool membership'
  );
}
function orderPaths(pool, leaves, count, links) {
  const visited = new Set();
  const via = [];
  for (const leaf of leaves) {
    const chain = [];
    const seen = new Set();
    let current = leaf;
    for (;;) {
      requireValue(!seen.has(current), 'Cyclic proxy detour');
      seen.add(current);
      visited.add(current);
      chain.push(current.link);
      if (!current.detour) {
        break;
      }
      current = links.get(current.detour);
      requireValue(current, 'Missing or unsupported proxy detour');
    }
    via.push(chain.reverse());
  }
  requireValue(visited.size === count, 'Cyclic proxy detour');
  if (pool) {
    const byTag = new Map(leaves.map((leaf, i) => [leaf.tag, via[i]]));
    const order = pool.outbounds;
    requireValue(
      Array.isArray(order) &&
        order.length &&
        order.length === leaves.length &&
        new Set(order).size === order.length &&
        order.every((tag) => tag && byTag.has(tag)),
      'Cannot preserve URLTest pool membership'
    );
    return order.map((tag) => byTag.get(tag));
  }
  requireValue(via.length, 'No supported proxy path');
  return via;
}

function importDNS(server) {
  const value = typeof server === 'string' ? server : server.address;
  if (value) {
    return isIP(value) ? `udp://${address(value)}:${server.port ?? 53}` : value;
  }
  const port =
    server.server_port ?? { tls: 853, https: 443 }[server.type] ?? 53;
  return `${server.type}://${address(server.server)}:${port}${server.path ?? ''}`;
}
function importHealth(result, url, interval) {
  if (url) {
    const probe = endpoint(url);
    requireValue(
      ['https', 'http'].includes(probe.type) && !probe.user,
      'Use an HTTP health URL without credentials'
    );
    result.probe = url;
  }
  if (interval) {
    const match = /^(\d+(?:\.\d+)?)(ms|s|m|h)$/.exec(interval);
    requireValue(match, 'Unsupported probe interval');
    result.interval = bounded(
      Number(match[1]) * { ms: 1, s: 1000, m: 60000, h: 3600000 }[match[2]],
      3600000
    );
  }
}
function importCandidates(data) {
  const outbounds = data.outbounds ?? [];
  const pools = outbounds.filter((out) => out.type === 'urltest');
  const [pool] = pools;
  requireValue(
    pools.length <= 1 &&
      (!pool || !data.route?.final || data.route.final === pool.tag),
    'Ambiguous URLTest pool'
  );
  const via = importPaths(data, pool);
  const result = { via, direct: [], domains: [] };
  importHealth(
    result,
    pool?.url ?? data.observatory?.probeURL,
    pool?.interval ?? data.observatory?.probeInterval
  );
  return result;
}
function importTool(data, sources) {
  const result = importCandidates(data);
  const dns = data.dns?.servers?.[0];
  if (dns) {
    result.dns = importDNS(dns);
  }
  const tun = data.inbounds?.find((i) => i.type === 'tun');
  if (tun) {
    result.ipv6 = [tun.address ?? []].flat().some((v) => v.includes(':'));
  }
  const rules = directRules(data);
  importRules(result, rules);
  importSets(data.route?.rule_set ?? [], rules, result, sources);
  return result;
}
function directRules(data) {
  const byTag = new Map(
    [...(data.outbounds ?? []), ...(data.endpoints ?? [])]
      .filter((out) => out.tag)
      .map((out) => [out.tag, out])
  );
  return (data.route?.rules ?? data.routing?.rules ?? []).filter((rule) => {
    const tag = rule.outbound ?? rule.outboundTag;
    const out = byTag.get(tag);
    if (!out) {
      // Legacy profiles can reference an implicit direct outbound.
      return tag === 'direct';
    }
    const direct = out.type === 'direct' || out.protocol === 'freedom';
    requireValue(tag !== 'direct' || direct, 'Conflicting direct tag');
    if (direct) {
      requireValue(
        onlyKeys(out, ['type', 'tag', 'protocol', 'settings']) &&
          !Object.keys(out.settings ?? {}).length,
        'Unsupported direct outbound settings'
      );
    }
    return direct;
  });
}
function importSets(sets, rules, result, sources) {
  const unused = new Set(sources.keys());
  const tags = new Set(sets.map((entry) => entry.tag));
  requireValue(tags.size === sets.length, 'Duplicate rule set tag');
  for (const rule of rules) {
    if (rule.rule_set) {
      requireValue(
        [rule.rule_set].flat().every((tag) => tags.has(tag)),
        'Missing direct rule set'
      );
    }
  }
  for (const entry of sets) {
    if (rules.some((rule) => [rule.rule_set].flat().includes(entry.tag))) {
      const inline = entry.type === 'inline';
      const source = inline ? entry : sources.get(entry.tag);
      requireValue(
        Array.isArray(source?.rules) && source.rules.length,
        'Supply local rules with --rule-set TAG=FILE'
      );
      if (!inline) {
        unused.delete(entry.tag);
      }
      importRules(result, source.rules);
    }
  }
  requireValue(!unused.size, 'Unused rule set input');
}
// Xray's domain: matches the apex as well. Encode only the restricted
// suffix form we can reconstruct without evaluating imported expressions.
export function xraySuffix(value) {
  if (!value.startsWith('.')) {
    return `domain:${value}`;
  }
  const name = webName(value.slice(1));
  return `regexp:^.+\\.${name.replaceAll('.', '\\.')}$`;
}
function importRuleValue(key, value, xray) {
  if ((key === 'ip' || key === 'ip_cidr') && isIP(value)) {
    return `${value}/${isIP(value) === 4 ? 32 : 128}`;
  }
  if (key === 'geoip' || key === 'geosite') {
    return `${key}:${value}`;
  }
  if (key === 'domain_keyword') {
    return `keyword:${value}`;
  }
  if (key === 'domain' && value.startsWith('regexp:')) {
    const suffix = value.slice('regexp:^.+'.length, -1).replaceAll('\\.', '.');
    requireValue(
      suffix.startsWith('.') && xraySuffix(suffix) === value,
      'Unsupported domain expression'
    );
    return suffix;
  }
  if (key === 'domain' && !value.includes(':')) {
    return xray ? `keyword:${value}` : `full:${value}`;
  }
  return value.replace(/^domain:/, '');
}
function importRules(result, rules) {
  for (const rule of rules) {
    // Xray combines these conditions with AND. Separate Tunnelink lists
    // would send traffic directly when only one condition matches.
    requireValue(
      !(rule.outboundTag && rule.ip && rule.domain),
      'Cannot preserve a combined Xray IP and domain rule'
    );
    const supported = new Set([
      'type',
      'outbound',
      'outboundTag',
      'action',
      'rule_set',
      'ip_cidr',
      'ip',
      'domain_suffix',
      'domain_keyword',
      'domain',
      'geoip',
      'geosite',
    ]);
    requireValue(
      Object.keys(rule).every((key) => supported.has(key)) &&
        (!rule.action || rule.action === 'route'),
      'Unsupported direct route constraints'
    );
    for (const [key, target] of [
      ['ip_cidr', 'direct'],
      ['ip', 'direct'],
      ['domain_suffix', 'domains'],
      ['domain_keyword', 'domains'],
      ['domain', 'domains'],
      ['geoip', 'direct'],
      ['geosite', 'domains'],
    ]) {
      for (const v of [rule[key] ?? []].flat()) {
        result[target].push(importRuleValue(key, v, rule.outboundTag));
      }
    }
  }
}
export function readConfig(text, format = 'lenv', sources = new Map()) {
  const input = text.trim();
  if (!sources.size && /^[a-z][\w+.-]*:\/\//i.test(input)) {
    return { via: [input] };
  }
  if (
    sources.size ||
    ['yaml', 'yml', 'json'].includes(format) ||
    input.startsWith('{')
  ) {
    const data = parse(input, { maxAliasCount: 10 });
    const profile =
      data?.outbounds || data?.endpoints?.some?.((e) => e.type === 'wireguard');
    requireValue(!sources.size || profile, 'Rule sets require a VPN profile');
    return profile ? importTool(data, sources) : data;
  }
  return fromLinks(input);
}
export function webName(name) {
  requireValue(
    typeof name === 'string' &&
      name.length <= 253 &&
      name
        .split('.')
        .every((part) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(part)),
    'Use a hostname without a port'
  );
  return name.toLowerCase();
}
function clientRows(c) {
  requireValue(
    c.client.length &&
      !c.engine &&
      !c.reverse &&
      c.ca &&
      c.key &&
      c.cert &&
      ['tls', 'https', 'vless'].includes(endpoint(c.listen).type),
    'Client permissions require a native mutual TLS listener'
  );
  const sites = new Set((c.site ?? []).map(([name]) => name));
  if (c.hostname) {
    sites.add(c.hostname);
  }
  const seen = new Set();
  return c.client.map((row) => {
    requireValue(
      Array.isArray(row) &&
        typeof row[0] === 'string' &&
        /^(?:[a-f0-9]{64}|(?:[a-f0-9]{2}:){31}[a-f0-9]{2})$/i.test(row[0]),
      'Supply a SHA-256 client certificate fingerprint'
    );
    const fingerprint = row[0].replaceAll(':', '').toLowerCase();
    const names = row.slice(1).map(webName);
    requireValue(
      !seen.has(fingerprint) &&
        (sites.size
          ? names.length && names.every((name) => sites.has(name))
          : !names.length),
      'Use one row per client with explicit web hostnames only for web routes'
    );
    seen.add(fingerprint);
    return [fingerprint, ...names];
  });
}
function validateRouteChecks(c) {
  if (c.routeCheck) {
    requireValue(
      c.routeCheck.length &&
        c.routeCheck.every(
          (row) =>
            Array.isArray(row) &&
            row.length === 2 &&
            typeof row[0] === 'string' &&
            /^[a-z0-9_.-]{1,15}$/i.test(row[0]) &&
            isIP(row[1]) &&
            !row[1].includes('%')
        ),
      'Supply an interface and numeric address for each route check'
    );
  }
}
export function normalize(data = {}) {
  const c = {
    listen: 'tcp://127.0.0.1:8080',
    allow: ['127.0.0.0/8', '::1/128'],
    deny: [],
    direct: [],
    domains: [],
    destinations: [],
    via: [],
    timeout: 4000,
    interval: 15000,
    ipv6: false,
    ...data,
  };
  for (const [key, value] of Object.entries(c)) {
    requireValue(fields.includes(key), 'Unknown field');
    if (lists.includes(key)) {
      requireValue(Array.isArray(value), 'Expected list');
    } else {
      requireValue(
        ['string', 'number', 'boolean'].includes(typeof value),
        'Expected scalar'
      );
    }
  }
  requireValue(
    !c.engine || ['sing-box', 'xray', 'rust'].includes(c.engine),
    'Unknown engine'
  );
  if (c.hostname !== undefined) {
    c.hostname = webName(c.hostname);
  }
  if (c.site) {
    const seen = new Set([c.hostname]);
    requireValue(
      c.site.length && (!c.target || c.hostname),
      'Use a hostname with the default web target'
    );
    c.site = c.site.map((row) => {
      requireValue(
        Array.isArray(row) && row.length >= 2,
        'Supply a hostname and origin for each site'
      );
      const name = webName(row[0]);
      requireValue(!seen.has(name), 'Duplicate hostname');
      seen.add(name);
      const urls = row.slice(1);
      const keys = urls.map((url) => {
        const { type, host, port } = endpoint(url);
        return `${type}://${address(host)}:${port}`;
      });
      requireValue(new Set(keys).size === urls.length, 'Duplicate site origin');
      return [name, ...urls];
    });
  }
  validateRouteChecks(c);
  if (c.client) {
    c.client = clientRows(c);
  }
  requireValue(c.allow.length, 'Allowlist cannot be empty');
  c.timeout = bounded(c.timeout, 120000);
  c.interval = bounded(c.interval, 3600000);
  requireValue(['true', 'false'].includes(String(c.ipv6)));
  c.ipv6 = String(c.ipv6) === 'true';
  for (const rule of [...c.allow, ...c.deny]) {
    ip.parseCIDR(rule);
  }
  for (const key of ['listen', 'target', 'probe', 'reverse', 'dns']) {
    if (c[key]) {
      endpoint(c[key]);
    }
  }
  for (const dest of c.destinations) {
    endpoint(dest);
  }
  c.via = c.via.map((chain) => {
    const hops = [chain].flat();
    requireValue(hops.length);
    for (const value of hops) {
      endpoint(value);
    }
    return hops;
  });
  return c;
}
export function serialize(c, { privateData = false } = {}) {
  const lines = [];
  for (const [key, value] of Object.entries(c)) {
    const rows = grouped.includes(key) ? value : [value];
    for (const row of rows) {
      if (Array.isArray(row) && !row.length) {
        continue;
      }
      const values = [row]
        .flat()
        .map((v) => escapeReference(privateData ? String(v) : 'REDACTED'));
      lines.push(`${key}: ${values.join(' ')}`);
    }
  }
  return `${lines.join('\n')}\n`;
}
