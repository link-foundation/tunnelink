import { parseArgs } from 'node:util';
import {
  readFileSync,
  existsSync,
  writeFileSync,
  watchFile,
  unwatchFile,
} from 'node:fs';
import { createInterface } from 'node:readline/promises';
import {
  endpoint,
  fields,
  grouped,
  lists,
  normalize,
  readConfig,
  serialize,
  requireValue,
} from './config.js';
import { reverse, serve } from './gateway.js';
import { ruleFiles } from './rule-files.js';
import { render } from './adapters.js';
import {
  diagnose,
  install,
  runContainer,
  runEngine,
  serviceUnit,
  testPaths,
} from './system.js';

const help = {
  start:
    'tunnelink <command> [--config FILE] [--listen URI] [--target URI] [--via URI,URI] [--probe HTTPS_URL]. Reads .lenv by default. Run docs WORD to search.',
  serve:
    'serve starts a native listener. TCP and UDP forward to target. TLS uses cert and key. HTTPS and HTTP accept CONNECT. SOCKS5, SSH and VLESS accept only configured destinations. SOCKS5 username and password are optional and require a protected network.',
  inspect:
    'inspect starts a web listener and stores up to 16 accepted requests of up to 64 KiB each in memory. Treat paths, queries and bodies as secrets. Use list, replay ID, clear or quit. Replay repeats side effects and omits cookies and authentication headers.',
  hostname:
    'serve --hostname app.example.org --listen http://127.0.0.1:8080 --target http://127.0.0.1:3000 publishes one HTTP origin, including WebSocket upgrades. Use HTTPS with cert and key for Basic authentication. Point target at a loopback reverse SSH bind for a remote app. export ngrok writes v3 HTTPS endpoints with allow and deny policy.',
  site: 'Repeat --site HOST,ORIGIN to share a web listener. Use --site HOST,ORIGIN,ORIGIN to rotate healthy replicas. Native pools check HEAD / at startup and every interval, start at the first 2xx or 3xx and return 503 if all fail. No automatic request replay. serve --watch --config FILE reloads native routes and access rules except on SSH. Restart for listener or certificate changes. Use export caddy for automatic HTTPS or caddy-local for private certificates.',
  via: 'Repeat --via for parallel paths. Separate nested hops with commas. A .lenv via link lists hops in order. A successful end-to-end probe enables each path. Failed paths are penalized.',
  client:
    'Use --client SHA256,HOST or a client row for each permitted certificate. Include every authorized hostname for web routes, and only the fingerprint on other mutual TLS listeners. Requires cert, key and ca. Unlisted clients are refused.',
  firewall:
    'Firewall allow and deny are source CIDR lists. Deny wins. Default loopback only. destinations are explicit TCP URLs for proxy requests. Add a ca to TLS listeners for mutual authentication.',
  ssh: 'ssh://user@host:22?pin=SHA256%3A... requires a verified host fingerprint and --identity FILE or a private configuration password. reverse uses --reverse tcp://host:port on the SSH server. To reverse UDP use udp:// addresses for both reverse and target with a Tunnelink relay. End each via path with a pinned SSH relay. Reverse authenticates paths concurrently and requests one bind. On disconnect it retries after interval milliseconds. Test checks login and the local target or probe without opening a remote port.',
  vpn: 'run --engine sing-box starts full TUN. run --engine xray starts SOCKS. Supply --probe https://host:443. VLESS links accept security, sni, pbk, sid, fp, flow, type and path. REALITY requires an engine.',
  wireguard:
    'For sing-box, use one wireguard://IP:PORT hop per via row. URL-encode the address, privateKey, publicKey and allowedIPs query values. Optional psk and keepalive. Keep keys in a private file.',
  routing:
    'direct CIDRs and domains independently bypass the VPN. Migration rejects Xray direct rules requiring both IP and domain matches. Bundled groups include geoip:private, geoip:ru and geosite:category-ru. DNS goes through the pool. ipv6 defaults to false.',
  test: 'test probes each configured path. diagnose checks interfaces, resolver, routing, service, privileges and ports. --engine sing-box or xray tests via ephemeral loopback proxies.',
  nativeRoutes:
    'Native stream listeners apply direct CIDRs to numeric destinations and domains to names after authorization. diagnose shows nativeRoutes in target then destinations order. Supply a separate probe for pool paths if target is direct. Use full:NAME for exact matches, .NAME for subdomains only and keyword:TEXT for substring matches anywhere in a name.',
  routeCheck:
    'Repeat diagnose --routeCheck INTERFACE,IP on Linux to verify each kernel route without sending packets. A mismatch or unavailable route exits nonzero and rolls back a new installation.',
  dns: 'diagnose --dnsCheck NAME --dnsExpected IP checks a controlled DNS record. A failed check exits nonzero and rolls back a new service installation. Default is the system resolver. Supply --dnsResolver udp://IP:PORT to test a specific resolver.',
  export:
    'export TOOL --output FILE writes private lenv, yaml, json, xml, nginx, traefik, iptables, ssh, docker, ngrok, caddy, caddy-local, sing-box or xray. Console output is always redacted. migrate --output FILE saves private .lenv.',
  migration:
    'Migrate sing-box paths with SOCKS5, HTTP(S), SSH or VLESS hops and separate WireGuard peers. A single URLTest pool must list every complete path exactly once. Review imported health URLs and intervals before running.',
  xray: 'Xray supports ordered VLESS, SOCKS5 and HTTP(S) proxy hops. Balancer and observatory selectors must cover exactly the complete paths. HTTPS proxies use system trust by default. Imported useSystemCA=false requires Xray. Use numeric UDP, TCP or HTTPS DNS endpoints. DNS over TLS needs sing-box.',
  rules:
    'migrate --config profile.json --rule-set TAG=FILE --output private.lenv imports an explicitly supplied direct rule set. Repeat for more tags. JSON source works with any extension. Compiled SRS needs sing-box on PATH.',
  install:
    'install --apply installs systemd boot persistence and restart on Linux. Without --apply prints the unit. container --apply runs an image behind a mutually authenticated TLS gateway.',
  tui: 'tui opens an interactive terminal menu. --explain displays offline docs. --config accepts .lenv, JSON, YAML and a file containing a VLESS link.',
};
function explain(word = '') {
  return (
    Object.values(help)
      .filter((line) => line.toLowerCase().includes(word.toLowerCase()))
      .join('\n') || 'No matching topic'
  );
}
export function options(argv) {
  const schema = Object.fromEntries(
    [...fields, 'config', 'output'].map((key) => [
      key,
      { type: 'string', multiple: lists.includes(key) },
    ])
  );
  schema['rule-set'] = { type: 'string', multiple: true };
  for (const name of ['apply', 'help', 'explain', 'watch']) {
    schema[name] = { type: 'boolean' };
  }
  const { positionals, values } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: schema,
  });
  const {
    config,
    output,
    apply,
    watch,
    help: usage,
    explain: docs,
    'rule-set': rules,
    ...opts
  } = values;
  const [cmd = 'docs', arg] = positionals;
  if (usage || docs || cmd === 'docs') {
    return { docs: explain(arg) };
  }
  requireValue(
    !rules || (cmd === 'migrate' && config),
    'Use --rule-set with migrate --config'
  );
  requireValue(
    !watch || (cmd === 'serve' && config),
    'Use --watch with serve --config'
  );
  const file = config ?? '.lenv';
  const base =
    config || existsSync(file)
      ? readConfig(
          readFileSync(file, 'utf8'),
          file.split('.').at(-1),
          ruleFiles(rules)
        )
      : {};
  parseHops(opts, arg);
  return {
    cmd,
    arg,
    output,
    apply,
    watch: watch ? { file, argv } : undefined,
    c: normalize({ ...base, ...opts }),
  };
}
function parseHops(opts, arg) {
  for (const key of grouped) {
    if (opts[key]) {
      opts[key] = opts[key].map((value) => value.split(','));
    }
  }
  if (arg?.startsWith('vless://')) {
    opts.via = [arg];
  }
}
async function menu(c) {
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  try {
    for (;;) {
      const answer = await rl.question(
        '[d] diagnose  [t] test  [c] configuration  [s] serve  [q] quit > '
      );
      if (answer === 'q') {
        return;
      }
      if (answer === 's') {
        return serve(c);
      }
      if (answer === 't') {
        console.table(await testPaths(c));
      }
      if (answer === 'd') {
        console.table(await diagnose(c));
      }
      if (answer === 'c') {
        console.log(serialize(c));
      }
    }
  } finally {
    rl.close();
  }
}
async function startContainer(c) {
  const proc = runContainer(c);
  try {
    const gateway = await serve(c);
    proc.closed.then(() => gateway.close());
    return {
      close() {
        proc.close();
        gateway.close();
      },
      closed: proc.closed,
    };
  } catch (error) {
    proc.close();
    throw error;
  }
}
async function watchGateway(c, { file, argv }) {
  requireValue(
    !c.engine && !c.reverse && endpoint(c.listen).type !== 'ssh',
    'Watch requires a native non-SSH listener'
  );
  const handle = await serve(c);
  const update = () => {
    try {
      handle.reload(options(argv).c);
      console.error('Reloaded routes');
    } catch {
      console.error('Invalid update. Keeping previous routes');
    }
  };
  watchFile(file, { interval: 1000 }, update);
  return {
    close() {
      unwatchFile(file, update);
      handle.close();
    },
  };
}
function exportFile(c, cmd, arg, output) {
  const value = render(c, cmd === 'migrate' ? 'lenv' : arg, {
    privateData: Boolean(output),
  });
  if (!output) {
    return value;
  }
  writeFileSync(output, value, { mode: 0o600, flag: 'wx' });
  return 'Saved private configuration';
}
async function inspectSites(c) {
  const handle = await serve(c, { inspect: true });
  const { history, replay, clear } = handle.inspector;
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  try {
    console.log(help.inspect);
    for await (const line of rl) {
      if (line === 'quit') {
        return;
      } else if (line === 'list') {
        console.log(JSON.stringify(history()));
      } else if (line === 'clear') {
        clear();
      } else if (/^replay [0-9]+$/.test(line)) {
        try {
          console.log('Replay status', await replay(Number(line.slice(7))));
        } catch {
          console.error('Replay failed or request unavailable');
        }
      } else {
        console.log(help.inspect);
      }
    }
  } finally {
    rl.close();
    handle.close();
  }
}
function execute({ cmd, arg, output, apply, c, watch }) {
  switch (cmd) {
    case 'inspect':
      return inspectSites(c);
    case 'serve':
      return watch ? watchGateway(c, watch) : serve(c);
    case 'reverse':
      return reverse(c);
    case 'run':
      return runEngine(c);
    case 'diagnose':
      return diagnose(c);
    case 'test':
      return testPaths(c);
    case 'install':
      return apply ? install(c) : serviceUnit();
    case 'container':
      return apply ? startContainer(c) : render(c, 'docker');
    case 'tui':
      return menu(c);
    case 'migrate':
    case 'export':
      return exportFile(c, cmd, arg, output);
    default:
      throw new Error('Unknown command');
  }
}
export async function cli(argv) {
  const request = options(argv);
  const result = request.docs ?? (await execute(request));
  if (result?.close) {
    const stop = () => result.close();
    process.once('SIGINT', stop);
    process.once('SIGTERM', stop);
    if (result.closed) {
      const code = await result.closed;
      requireValue(!code || Array.isArray(code), 'Process failed');
    }
  } else if (result) {
    console.log(
      typeof result === 'string' ? result : JSON.stringify(result, null, 2)
    );
    if (
      (Array.isArray(result) && result.some((item) => !item.ok)) ||
      ['failed', 'mismatch'].includes(result.dnsCheck) ||
      result.routeChecks?.some((value) => value !== 'matched')
    ) {
      process.exitCode = 1;
    }
  }
}
