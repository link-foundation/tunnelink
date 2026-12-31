import { stringify } from 'yaml';
import { isIPv6 } from 'node:net';
import {
  address,
  bounded,
  endpoint,
  requireValue,
  serialize,
} from './config.js';
import { caddy, managedSites } from './sites.js';
import { singBox, xray } from './vpn.js';

function authority(ep) {
  return `${address(ep.host)}:${ep.port}`;
}
function safe(path) {
  requireValue(/^[\w./-]+$/.test(path) && path, 'Unsafe path');
  return path;
}
function ngrok(c, l) {
  return stringify({
    version: 3,
    agent: { web_addr: false },
    endpoints: managedSites(c, l).map(({ name, urls }, index) => {
      requireValue(urls.length === 1, 'ngrok requires one origin per site');
      return {
        name: index ? `tunnelink-${index}` : 'tunnelink',
        url: `https://${name}`,
        upstream: { url: urls[0] },
        traffic_policy: {
          on_http_request: [
            {
              actions: [
                {
                  type: 'restrict-ips',
                  config: { enforce: true, allow: c.allow, deny: c.deny },
                },
              ],
            },
          ],
        },
      };
    }),
  });
}
function nginx(c, l, t) {
  const tls = ['https', 'tls'].includes(l.type);
  const lines = [
    `listen ${authority(l)}${tls ? ' ssl' : ''}${l.type === 'udp' ? ' udp' : ''};`,
  ];
  if (tls) {
    lines.push(
      `ssl_certificate ${safe(c.cert)};`,
      `ssl_certificate_key ${safe(c.key)};`
    );
    if (c.ca) {
      lines.push(
        `ssl_client_certificate ${safe(c.ca)};`,
        'ssl_verify_client on;'
      );
    }
  }
  for (const cidr of c.deny) {
    lines.push(`deny ${cidr};`);
  }
  for (const cidr of c.allow) {
    lines.push(`allow ${cidr};`);
  }
  lines.push('deny all;', `proxy_pass ${authority(t)};`);
  return `stream {\n  server {\n    ${lines.join('\n    ')}\n  }\n}\n`;
}
function traefik(c, l, t) {
  requireValue(
    !c.deny.length,
    'Traefik requires an explicit positive allowlist'
  );
  const secure = ['tls', 'https'].includes(l.type);
  const tcp = {
    routers: {
      link: {
        entryPoints: ['tunnelink'],
        rule: 'HostSNI(\u0060*\u0060)',
        middlewares: ['guard'],
        service: 'link',
        tls: secure ? {} : undefined,
      },
    },
    middlewares: { guard: { ipAllowList: { sourceRange: c.allow } } },
    services: {
      link: { loadBalancer: { servers: [{ address: authority(t) }] } },
    },
  };
  const tls = secure
    ? {
        certificates: [{ certFile: safe(c.cert), keyFile: safe(c.key) }],
        options: c.ca
          ? {
              default: {
                clientAuth: {
                  caFiles: [safe(c.ca)],
                  clientAuthType: 'RequireAndVerifyClientCert',
                },
              },
            }
          : undefined,
      }
    : undefined;
  return stringify({ tcp, tls });
}
function ssh(c, l, t) {
  requireValue(
    c.via.length === 1 &&
      c.via[0].length === 1 &&
      t?.type === 'tcp' &&
      !t.user &&
      !l.user,
    'OpenSSH needs one SSH hop and a fixed TCP target'
  );
  const hop = endpoint(c.via[0][0]);
  requireValue(hop.type === 'ssh' && /^[\w.-]+$/.test(hop.user));
  const remote = c.reverse ? endpoint(c.reverse) : null;
  requireValue(
    !remote || (remote.type === 'tcp' && !remote.user),
    'OpenSSH reverse forwarding requires a TCP bind'
  );
  return `Host tunnelink
  HostName ${hop.host}
  User ${hop.user}
  Port ${hop.port}
  StrictHostKeyChecking yes
  ExitOnForwardFailure yes
  ServerAliveInterval 15
  ${remote ? 'Remote' : 'Local'}Forward ${authority(remote ?? l)} ${authority(t)}
${c.identity ? `  IdentityFile ${safe(c.identity)}\n` : ''}`;
}
function firewall(c, l) {
  const protocol = l.type === 'udp' ? 'udp' : 'tcp';
  const base = `-A INPUT -p ${protocol} --dport ${l.port}`;
  const family = (cidr) => isIPv6(cidr.split('/')[0]) === isIPv6(l.host);
  return [
    '*filter',
    ...c.deny.filter(family).map((v) => `${base} -s ${v} -j DROP`),
    ...c.allow.filter(family).map((v) => `${base} -s ${v} -j ACCEPT`),
    `${base} -j DROP`,
    'COMMIT',
    '',
  ].join('\n');
}
export function containerArgs(c) {
  const target = endpoint(c.target);
  requireValue(
    target.host === '127.0.0.1' &&
      endpoint(c.listen).type === 'tls' &&
      c.ca &&
      c.key &&
      c.cert,
    'Container needs loopback target and mutual TLS'
  );
  requireValue(/^[a-z0-9][a-z0-9_.:/@-]+$/i.test(c.image) && c.image);
  return [
    'run',
    '--rm',
    '--init',
    '--cap-drop=ALL',
    '--security-opt=no-new-privileges',
    '-p',
    `127.0.0.1:${target.port}:${bounded(c.containerPort)}`,
    c.image,
  ];
}
function xml(c) {
  const escape = (v) =>
    String(v)
      .replaceAll('&', '&amp;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;');
  const nested = (key, row) =>
    key === 'site'
      ? `<hostname>${escape(row[0])}</hostname>${row
          .slice(1)
          .map((url) => `<target>${escape(url)}</target>`)
          .join('')}`
      : key === 'client'
        ? `<fingerprint>${escape(row[0])}</fingerprint>${row
            .slice(1)
            .map((v) => `<hostname>${escape(v)}</hostname>`)
            .join('')}`
        : row.map((v) => `<hop>${escape(v)}</hop>`).join('');
  const values = Object.entries(c).flatMap(([key, value]) =>
    (Array.isArray(value) ? value : [value]).map(
      (item) =>
        `  <${key}>${Array.isArray(item) ? nested(key, item) : escape(item)}</${key}>`
    )
  );
  return `<tunnelink>\n${values.join('\n')}\n</tunnelink>\n`;
}
function validateStream(tool, c, l, t) {
  if (tool === 'nginx' || tool === 'traefik') {
    const udp = tool === 'nginx' && l.type === 'udp';
    requireValue(
      !l.user &&
        !t?.user &&
        !c.reverse &&
        (udp || ['tcp', 'tls'].includes(l.type)) &&
        t?.type === (udp ? 'udp' : 'tcp') &&
        (l.type === 'tls' || ![c.ca, c.cert, c.key].some(Boolean)),
      'Stream exports require a fixed TCP or TLS listener and TCP target, or nginx UDP forwarding'
    );
  }
}
export function render(c, tool = 'lenv', { privateData = false } = {}) {
  if (tool === 'lenv') {
    return serialize(c, { privateData });
  }
  const l = endpoint(c.listen);
  const t = c.target ? endpoint(c.target) : null;
  const adapters = new Map([
    ['ngrok', ngrok],
    ['caddy', (v, listen) => caddy(v, listen)],
    ['caddy-local', (v, listen) => caddy(v, listen, true)],
    ['nginx', nginx],
    ['traefik', traefik],
    ['ssh', ssh],
    ['iptables', firewall],
    ['xml', xml],
    ['yaml', stringifyConfig],
  ]);
  if (!privateData) {
    requireValue(
      adapters.has(tool) ||
        ['xray', 'sing-box', 'json', 'docker'].includes(tool),
      'Unknown adapter'
    );
    return serialize(c);
  }
  requireValue(
    !(c.hostname || c.site) ||
      [
        'xml',
        'json',
        'yaml',
        'iptables',
        'ngrok',
        'caddy',
        'caddy-local',
      ].includes(tool),
    'Stream adapters cannot enforce hostname routing'
  );
  requireValue(
    !c.client || ['xml', 'json', 'yaml'].includes(tool),
    'This adapter cannot enforce client certificate permissions'
  );
  validateStream(tool, c, l, t);
  if (adapters.has(tool)) {
    return adapters.get(tool)(c, l, t);
  }
  const engines = new Map([
    ['xray', xray],
    ['sing-box', singBox],
    ['json', (v) => v],
    ['docker', containerArgs],
  ]);
  requireValue(engines.has(tool), 'Unknown adapter');
  return JSON.stringify(engines.get(tool)(c), null, 2);
}
function stringifyConfig(c) {
  return stringify(c);
}
