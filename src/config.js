import { Parser, escapeReference } from 'links-notation';
import { parse } from 'yaml';
import ip from 'ipaddr.js';
import { URL } from 'node:url';
import { isIP } from 'node:net';

export const lists = [
  'allow',
  'deny',
  'via',
  'direct',
  'domains',
  'destinations',
];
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
      (data[id] ??= []).push(...(id === 'via' ? [entries] : entries));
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
  };
}
function vlessLink(out) {
  const xray = out.protocol === 'vless';
  const server = xray ? out.settings.vnext[0] : out;
  const user = xray ? server.users[0] : out;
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
function importTool(data) {
  const via = data.outbounds
    .filter((o) => (o.type ?? o.protocol) === 'vless')
    .map(vlessLink);
  requireValue(via.length, 'No VLESS outbound');
  const dns = data.dns?.servers?.[0];
  const result = { via, direct: [], domains: [] };
  if (dns) {
    result.dns =
      typeof dns === 'string'
        ? dns
        : (dns.address ??
          `${dns.type}://${address(dns.server)}:${dns.server_port ?? 53}`);
    if (isIP(result.dns)) {
      result.dns = `udp://${address(result.dns)}:53`;
    }
  }
  const rules = data.route?.rules ?? data.routing?.rules ?? [];
  importRules(result, rules);
  importSets(data.route?.rule_set ?? [], rules, result);
  return result;
}
function importSets(sets, rules, result) {
  for (const entry of sets) {
    if (
      rules.some(
        (rule) =>
          rule.outbound === 'direct' &&
          [rule.rule_set].flat().includes(entry.tag)
      )
    ) {
      requireValue(
        entry.type === 'inline',
        'Supply local inline rules for migration'
      );
      importRules(
        result,
        entry.rules.map((r) => ({ ...r, outbound: 'direct' }))
      );
    }
  }
}
function importRules(result, rules) {
  for (const rule of rules) {
    if ((rule.outbound ?? rule.outboundTag) !== 'direct') {
      continue;
    }
    for (const [key, target] of [
      ['ip_cidr', 'direct'],
      ['ip', 'direct'],
      ['domain_suffix', 'domains'],
      ['domain', 'domains'],
      ['geoip', 'direct'],
      ['geosite', 'domains'],
    ]) {
      for (const v of [rule[key] ?? []].flat()) {
        const item = ['geoip', 'geosite'].includes(key)
          ? `${key}:${v}`
          : key === 'domain' && !v.includes(':')
            ? `full:${v}`
            : v.replace(/^domain:/, '');
        result[target].push(item);
      }
    }
  }
}
export function readConfig(text, format = 'lenv') {
  const input = text.trim();
  if (/^[a-z][\w+.-]*:\/\//i.test(input)) {
    return { via: [input] };
  }
  if (
    format === 'yaml' ||
    format === 'yml' ||
    format === 'json' ||
    input.startsWith('{')
  ) {
    const data = parse(input, { maxAliasCount: 10 });
    return data.outbounds ? importTool(data) : data;
  }
  return fromLinks(input);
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
    requireValue(
      typeof c.hostname === 'string' &&
        /^[a-z0-9][a-z0-9.-]*$/i.test(c.hostname),
      'Use a hostname without a port'
    );
    c.hostname = c.hostname.toLowerCase();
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
    const rows = key === 'via' ? value : [value];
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
