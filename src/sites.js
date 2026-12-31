import { address, endpoint, requireValue, webName } from './config.js';

export function webOrigins(c, listen) {
  requireValue(
    ['http', 'https'].includes(listen.type) &&
      !c.via.length &&
      !c.engine &&
      !c.probe &&
      !c.reverse &&
      !c.destinations.length,
    'Use a fixed HTTP(S) origin for hostname routing'
  );
  return parseOrigins(c);
}
function parseOrigins(c) {
  const rows = [...(c.site ?? [])];
  if (c.hostname) {
    requireValue(c.target, 'Supply the default web target');
    rows.unshift([c.hostname, c.target]);
  }
  requireValue(
    rows.length && (!c.target || c.hostname),
    'Supply a hostname for each origin'
  );
  const origins = new Map();
  for (const [name, ...urls] of rows) {
    const targets = urls.map(endpoint);
    requireValue(
      webName(name) === name &&
        !origins.has(name) &&
        targets.length &&
        targets.every(
          (origin) =>
            ['http', 'https'].includes(origin.type) &&
            origin.path === '/' &&
            !origin.user &&
            !origin.password
        ),
      'Use unique hostnames and HTTP(S) origins without credentials or paths'
    );
    origins.set(name, targets);
  }
  return origins;
}

export function managedSites(c, listen) {
  requireValue(
    listen.type === 'https' && !listen.user && !c.key && !c.cert && !c.ca,
    'Managed HTTPS requires an HTTPS listener without local authentication or certificates'
  );
  return [...webOrigins(c, listen)].map(([name, targets]) => ({
    name,
    urls: targets.map(
      (origin) => `${origin.type}://${address(origin.host)}:${origin.port}`
    ),
  }));
}

export function caddy(c, listen, local = false) {
  requireValue(
    c.allow.length &&
      [...c.allow, ...c.deny].every((cidr) => /^[\da-f:./]+$/i.test(cidr)),
    'Use numeric CIDRs for Caddy'
  );
  const lines = [
    '{',
    '\tadmin off',
    '\tauto_https disable_redirects',
    '\tskip_install_trust',
    ...(local ? ['\tlocal_certs'] : []),
    '}',
  ];
  for (const { name, urls } of managedSites(c, listen)) {
    requireValue(
      new Set(urls.map((url) => endpoint(url).type)).size === 1,
      'Caddy requires one origin scheme per site'
    );
    lines.push(
      '',
      `https://${name}:${listen.port} {`,
      `\tbind ${address(listen.host)}`,
      '\troute {'
    );
    if (c.deny.length) {
      lines.push(
        `\t\t@blocked remote_ip ${c.deny.join(' ')}`,
        '\t\trespond @blocked 403'
      );
    }
    lines.push(
      `\t\t@trusted remote_ip ${c.allow.join(' ')}`,
      `\t\treverse_proxy @trusted ${urls.join(' ')} {`,
      ...(urls.length > 1
        ? [
            '\t\t\tlb_policy round_robin',
            '\t\t\thealth_uri /',
            '\t\t\thealth_method HEAD',
            `\t\t\thealth_interval ${c.interval}ms`,
            `\t\t\thealth_timeout ${c.timeout}ms`,
          ]
        : []),
      '\t\t\theader_up -Forwarded',
      '\t\t\theader_up -X-Real-IP',
      '\t\t}',
      '\t\trespond 403',
      '\t}',
      '}'
    );
  }
  return `${lines.join('\n')}\n`;
}
