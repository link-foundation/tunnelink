import { nativeRoute } from './vpn.js';
import { ingress } from './ingress.js';
import { agentUDP, bindAddress, relayUDP } from './reverse-udp.js';
import { nativeForward } from './forward.js';
import net from 'node:net';
import tls from 'node:tls';
import dgram from 'node:dgram';
import { once } from 'node:events';
import { setTimeout as delay } from 'node:timers/promises';
import { readFileSync } from 'node:fs';
import {
  address,
  allowed,
  endpoint,
  normalize,
  requireValue,
} from './config.js';
import {
  credentials,
  dial,
  incoming,
  login,
  httpHeader,
  trustedClient,
} from './transport.js';

function paths(c) {
  return c.via.length ? c.via : [[]];
}
export async function probe(chain, c) {
  const dest = endpoint(c.probe ?? c.target);
  if (dest.type === 'udp') {
    return probeUDP(chain, dest, c);
  }
  requireValue(
    !dest.user && ['tcp', 'tls', 'http', 'https'].includes(dest.type),
    'Unsupported probe'
  );
  const stream = await dial(chain, dest, c);
  const timer = setTimeout(() => stream.destroy(), c.timeout);
  try {
    if (['https', 'http'].includes(dest.type)) {
      stream.write(
        `HEAD ${dest.path || '/'} HTTP/1.1\r\nHost: ${address(dest.host)}:${dest.port}\r\nConnection: close\r\n\r\n`
      );
      requireValue(
        /^HTTP\/1\.[01] [23]\d\d(?: |\r\n)/.test(await httpHeader(stream))
      );
    }
  } finally {
    clearTimeout(timer);
    stream.destroy();
  }
}
async function probeUDP(chain, dest, c) {
  requireValue(!chain.length);
  const socket = datagram(dest.host);
  const timer = setTimeout(
    () => socket.emit('error', new Error('UDP timeout')),
    c.timeout
  );
  try {
    socket.connect(dest.port, dest.host);
    await once(socket, 'connect');
    const reply = once(socket, 'message');
    socket.send(Buffer.from('tunnelink'));
    await reply;
  } finally {
    clearTimeout(timer);
    socket.close();
  }
}
// A cold path has no priority. Promote it only on a successful probe.
// Penalize failures across rounds to prevent a flapping path winning immediately.
export class Pool {
  constructor(c, check = probe) {
    this.config = c;
    this.check = check;
    this.route = check === probe && c.via.length ? nativeRoute(c) : undefined;
    this.needsProbe = Boolean(
      !c.probe && c.target && this.route?.(endpoint(c.target).host) === 'direct'
    );
    requireValue(
      !this.needsProbe ||
        c.destinations.every(
          (uri) => this.route(endpoint(uri).host) === 'direct'
        ),
      'Supply a separate pool probe for a direct target'
    );
    this.links = paths(c).map((chain, index) => ({
      chain,
      index,
      failures: 0,
      ok: false,
      ms: 0,
    }));
    this.cursor = 0;
  }
  async sample(link) {
    const start = Date.now();
    try {
      // Never disclose a direct-only target to a proxy during warm-up.
      requireValue(!this.needsProbe, 'Supply a separate pool probe');
      await this.check(link.chain, this.config);
      link.ok = true;
      link.failures = Math.max(0, link.failures - 1);
    } catch {
      this.fail(link);
    }
    link.ms = Date.now() - start;
    return {
      index: link.index,
      ok: link.ok,
      ms: link.ms,
      failures: link.failures,
    };
  }
  fail(link) {
    link.ok = false;
    link.failures = Math.min(8, link.failures + 2);
  }
  refresh() {
    if (!this.round) {
      this.pending = this.links.map((link) => this.sample(link));
      this.round = Promise.all(this.pending).finally(() => {
        this.round = null;
      });
    }
    return this.round;
  }
  async open(to) {
    if (this.route?.(to.host) === 'direct') {
      return dial([], to, this.config);
    }
    requireValue(!this.needsProbe, 'Supply a separate pool probe');
    if (!this.links.some((l) => l.ok)) {
      this.refresh();
      await Promise.any(
        this.pending.map(async (p) => requireValue((await p).ok))
      );
    }
    const offset = this.cursor++ % this.links.length;
    const order = [
      ...this.links.slice(offset),
      ...this.links.slice(0, offset),
    ].sort((a, b) => a.failures - b.failures);
    for (const link of order) {
      if (!link.ok) {
        continue;
      }
      try {
        return await dial(link.chain, to, this.config);
      } catch {
        this.fail(link);
      }
    }
    // A concurrent cold probe may still be in progress.
    if (this.round) {
      await this.round;
      if (this.links.some((l) => l.ok)) {
        return this.open(to);
      }
    }
    throw new Error('All routes failed');
  }
}
function bridge(a, b) {
  for (const [x, y] of [
    [a, b],
    [b, a],
  ]) {
    x.on('error', () => y.destroy()).on('close', () => y.destroy());
    x.pipe(y);
  }
}
function checkDestination(c, req) {
  const targets = [...c.destinations, ...(c.target ? [c.target] : [])].map(
    endpoint
  );
  const dest = targets.find((t) => t.host === req.host && t.port === req.port);
  requireValue(dest, 'Forbidden destination');
  return dest;
}
async function forward(socket, c, listener, pool) {
  const timer = setTimeout(() => socket.destroy(), c.timeout * 2);
  try {
    const fixed = ['tcp', 'tls'].includes(listener.type);
    const req = fixed ? null : await incoming(socket, listener);
    const dest = fixed ? endpoint(c.target) : checkDestination(c, req);
    const out = await pool.open(dest);
    if (socket.destroyed) {
      out.destroy();
      return;
    }
    if (req) {
      socket.write(req.reply);
    }
    bridge(socket, out);
  } catch {
    socket.destroy();
  } finally {
    clearTimeout(timer);
  }
}
function datagram(host) {
  return dgram.createSocket(net.isIPv6(host) ? 'udp6' : 'udp4');
}
function updatedConfig(c, input) {
  const next = normalize(input);
  checkBindings(next);
  requireValue(
    !next.hostname &&
      !next.site &&
      !next.engine &&
      !next.reverse &&
      ['listen', 'ca', 'key', 'cert'].every((key) => next[key] === c[key]) &&
      (!c.client || next.client),
    'Restart to change the listener, TLS settings or remove client restrictions'
  );
  return c.adapters ? { ...next, adapters: c.adapters } : next;
}
function udpTarget(c) {
  const target = endpoint(c.target);
  requireValue(
    target.type === 'udp' && !c.via.length,
    'UDP requires a direct UDP target'
  );
  return target;
}
async function udpGateway(c, listener) {
  let target = udpTarget(c);
  let closed = false;
  const server = datagram(listener.host);
  const peers = new Map();
  server.on('message', (data, peer) => {
    if (!allowed(c, peer.address)) {
      return;
    }
    const key = `${peer.address}:${peer.port}`;
    if (!peers.has(key)) {
      if (peers.size >= 1024) {
        return;
      }
      const socket = datagram(target.host);
      const close = () => {
        if (peers.get(key)?.socket !== socket) {
          return;
        }
        clearTimeout(peers.get(key).timer);
        peers.delete(key);
        socket.close();
      };
      peers.set(key, { socket, close, queue: [] });
      socket.once('error', close);
      socket.on('message', (reply) => {
        if (peers.get(key)?.socket === socket) {
          server.send(reply, peer.port, peer.address);
        }
      });
      socket.connect(target.port, target.host, () => {
        const state = peers.get(key);
        if (state?.socket !== socket) {
          return;
        }
        state.ready = true;
        socket.send(data);
        for (const packet of state.queue) {
          socket.send(packet);
        }
        state.queue = [];
      });
    } else if (peers.get(key).ready) {
      peers.get(key).socket.send(data);
    } else if (peers.get(key).queue.length < 8) {
      peers.get(key).queue.push(data);
    }
    const state = peers.get(key);
    clearTimeout(state.timer);
    state.timer = setTimeout(state.close, c.timeout);
  });
  server.bind(listener.port, listener.host);
  await once(server, 'listening');
  const reset = () => {
    for (const peer of peers.values()) {
      peer.close();
    }
  };
  return {
    reload(input) {
      requireValue(!closed);
      const next = updatedConfig(c, input);
      const dest = udpTarget(next);
      reset();
      c = next;
      target = dest;
    },
    close() {
      if (closed) {
        return;
      }
      closed = true;
      reset();
      server.close();
    },
  };
}
function reverseListener(client, c) {
  const remote = endpoint(c.reverse);
  let server;
  client.on('close', () => server?.close());
  client.on('request', (accept, reject, name, info) => {
    if (
      info?.bindAddr !== bindAddress(remote) ||
      info.bindPort !== remote.port
    ) {
      reject?.();
      return;
    }
    if (name === 'cancel-tcpip-forward' && server) {
      server.close();
      server = null;
      accept?.();
      return;
    }
    if (name !== 'tcpip-forward' || server) {
      reject?.();
      return;
    }
    const udp = remote.type === 'udp';
    server = udp
      ? relayUDP(client, remote, c)
      : net.createServer((socket) => {
          socket.on('error', () => socket.destroy());
          if (!allowed(c, socket.remoteAddress)) {
            socket.destroy();
            return;
          }
          client.forwardOut(
            remote.host,
            remote.port,
            socket.remoteAddress,
            socket.remotePort,
            (error, channel) => {
              if (error) {
                socket.destroy();
                return;
              }
              bridge(socket, channel);
            }
          );
        });
    server.once('error', (error) => {
      if (process.env.TUNNELINK_DEBUG === '1') {
        const reason = ['EADDRINUSE', 'EADDRNOTAVAIL', 'EACCES'].includes(
          error.code
        )
          ? error.code
          : 'listen failed';
        console.error('Tunnelink relay listener', reason);
      }
      server = null;
      reject?.();
    });
    if (udp) {
      server.bind(remote.port, remote.host, () => accept?.());
    } else {
      server.listen(remote.port, remote.host, () => accept?.());
    }
  });
}
async function sshGateway(c, pool, sockets) {
  const { Server, utils } = (await import('ssh2')).default;
  const { user } = endpoint(c.listen);
  const key = utils.parseKey(readFileSync(c.clientKey));
  requireValue(!Array.isArray(key) && !(key instanceof Error));
  const server = new Server(
    { hostKeys: [readFileSync(c.key)] },
    (client, info) => {
      const session = { destroy: () => client.end() };
      sockets.add(session);
      client.once('close', () => sockets.delete(session));
      client.on('error', () => client.end());
      if (!allowed(c, info.ip)) {
        client.end();
        return;
      }
      client.on('authentication', (ctx) => {
        if (
          ctx.method === 'publickey' &&
          (!user || ctx.username === user) &&
          ctx.key.data.equals(key.getPublicSSH()) &&
          (!ctx.signature ||
            key.verify(ctx.blob, ctx.signature, ctx.hashAlgo) === true)
        ) {
          ctx.accept();
        } else {
          ctx.reject();
        }
      });
      if (c.reverse) {
        client.once('ready', () => reverseListener(client, c));
      }
      client.on('ready', () =>
        client.on('tcpip', (accept, reject, req) => {
          try {
            const dest = checkDestination(c, {
              host: req.destIP,
              port: req.destPort,
            });
            pool.open(dest).then((out) => bridge(accept(), out), reject);
          } catch {
            reject();
          }
        })
      );
    }
  );
  return server;
}
function validateListener(c, listener) {
  requireValue(
    ['tcp', 'tls', 'http', 'https', 'socks5', 'ssh', 'vless'].includes(
      listener.type
    ),
    'Unknown listener'
  );
  const relay = listener.type === 'ssh' && c.reverse;
  if (relay) {
    requireValue(
      ['tcp', 'udp'].includes(endpoint(c.reverse).type),
      'SSH reverse needs a TCP or UDP bind'
    );
  }
  requireValue(relay || c.target || c.probe, 'Need a target or probe');
  if (['tcp', 'tls'].includes(listener.type)) {
    requireValue(c.target);
  }
  if (c.target) {
    requireValue(
      ['tcp', 'tls', 'http', 'https'].includes(endpoint(c.target).type),
      'Unsupported target'
    );
  }
  if (listener.type === 'socks5' && listener.user) {
    requireValue(
      listener.password &&
        Buffer.byteLength(listener.user) <= 255 &&
        Buffer.byteLength(listener.password) <= 255,
      'SOCKS requires username and password of 1 to 255 bytes'
    );
  }
}
function checkBindings(c) {
  const listener = endpoint(c.listen);
  if (listener.user) {
    requireValue(
      ['http', 'https', 'socks5'].includes(listener.type) ||
        (['ssh', 'vless'].includes(listener.type) && !listener.password),
      'Unsupported listener credentials'
    );
  }
  for (const uri of [c.target, c.reverse, c.probe, ...c.destinations]) {
    requireValue(
      !uri || !endpoint(uri).user,
      'Unsupported endpoint credentials'
    );
  }
  return listener;
}
export async function serve(c, { adapters, inspect = false } = {}) {
  if (Object.hasOwn(c, 'client')) {
    c = normalize(c);
  }
  const listener = checkBindings(c);
  if (adapters) {
    requireValue(!c.engine && adapters instanceof Map);
    c = { ...c, adapters };
  }
  if (c.hostname || c.site) {
    return ingress(c, listener, inspect);
  }
  requireValue(!inspect, 'Inspection requires hostname routing');
  if (c.engine === 'rust') {
    return nativeForward(c);
  }
  requireValue(!c.engine, 'Use run for VPN engines');
  if (listener.type === 'udp') {
    return udpGateway(c, listener);
  }
  validateListener(c, listener);
  let pool = new Pool(c);
  const sockets = new Set();
  const accept = (socket) => {
    socket.on('error', () => socket.destroy());
    if (!allowed(c, socket.remoteAddress) || !trustedClient(c, socket)) {
      socket.destroy();
      return;
    }
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
    forward(socket, c, listener, pool);
  };
  const server = await createListener(c, listener, pool, accept, sockets);
  server.listen(listener.port, listener.host);
  await once(server, 'listening');
  let timer;
  const start = () => {
    if (!pool.needsProbe && (c.target || c.probe)) {
      pool.refresh();
      timer = globalThis.setInterval(() => pool.refresh(), c.interval);
    }
  };
  const reset = () => {
    globalThis.clearInterval(timer);
    for (const socket of sockets) {
      socket.destroy();
    }
  };
  start();
  let closed = false;
  function reload(input) {
    requireValue(!closed);
    const next = updatedConfig(c, input);
    validateListener(next, listener);
    const replacement = new Pool(next);
    reset();
    c = next;
    pool = replacement;
    start();
  }
  return {
    get pool() {
      return pool;
    },
    reload: listener.type === 'ssh' ? undefined : reload,
    close() {
      if (closed) {
        return;
      }
      closed = true;
      reset();
      server.close();
    },
  };
}
function createListener(c, listener, pool, accept, sockets) {
  if (listener.type === 'ssh') {
    return sshGateway(c, pool, sockets);
  }
  if (['tls', 'https', 'vless'].includes(listener.type)) {
    requireValue(c.key && c.cert, 'TLS requires cert and key');
    return tls.createServer(
      {
        ...credentials(c),
        requestCert: Boolean(c.ca),
        rejectUnauthorized: true,
        handshakeTimeout: c.timeout,
      },
      accept
    );
  }
  return net.createServer({ allowHalfOpen: listener.type === 'tcp' }, accept);
}
function reverseEndpoints(c) {
  requireValue(
    c.via.length && !c.engine && !c.hostname && !c.site && !c.client,
    'Reverse requires routes ending in SSH'
  );
  for (const chain of c.via) {
    const hop = endpoint(chain.at(-1));
    requireValue(
      hop.type === 'ssh' && hop.options.pin && hop.user,
      'Each reverse route needs a final SSH relay with user and pin'
    );
  }
  const remote = endpoint(c.reverse);
  const target = endpoint(c.target);
  requireValue(
    (remote.type === 'tcp' &&
      ['tcp', 'tls', 'http', 'https'].includes(target.type)) ||
      (remote.type === 'udp' && target.type === 'udp')
  );
  return { remote, target };
}

// Dial the relay through the preceding stream hops. Only an authenticated
// session selected by bindReverse can request the listening port.
async function relaySession(chain, c, signal) {
  const hop = endpoint(chain.at(-1));
  const stream = await dial(chain.slice(0, -1), hop, c, signal);
  try {
    signal?.throwIfAborted();
    const client = await login(stream, hop, c);
    const closed = new Promise((resolve) => client.once('close', resolve));
    return { client, closed, close: () => client.end() };
  } catch (error) {
    stream.destroy();
    throw error;
  }
}
export async function testReverse(chain, c) {
  checkBindings(c);
  reverseEndpoints({ ...c, via: [chain] });
  const session = await relaySession(chain, c);
  try {
    await probe([], c);
  } finally {
    session.close();
  }
}

async function publish(session, c, { remote, target }) {
  const { client, closed } = session;
  client.on('tcp connection', (info, accept, reject) => {
    if (!net.isIP(info.srcIP) || !allowed(c, info.srcIP)) {
      reject();
      return;
    }
    if (remote.type === 'udp') {
      agentUDP(accept(), target, c.timeout);
      return;
    }
    dial([], target, c).then((out) => bridge(accept(), out), reject);
  });
  let timer;
  try {
    const bound = new Promise((resolve) => {
      timer = setTimeout(() => resolve(false), c.timeout);
      client.forwardIn(bindAddress(remote), remote.port, (err) =>
        resolve(!err)
      );
    });
    requireValue(
      await Promise.race([bound, closed.then(() => false)]),
      'Remote binding refused'
    );
  } finally {
    clearTimeout(timer);
  }
}

function relayTrace(index, stage) {
  if (process.env.TUNNELINK_DEBUG === '1') {
    console.error('Tunnelink relay route', index, stage);
  }
}
// Race authentication, never publication. If the fastest relay refuses
// the port, try the next authenticated route before failing the round.
async function bindReverse(c, endpoints, signal) {
  signal.throwIfAborted();
  const pending = new Map();
  const cancel = () => {
    for (const controller of pending.keys()) {
      controller.abort();
    }
  };
  signal.addEventListener('abort', cancel, { once: true });
  for (const [index, chain] of c.via.entries()) {
    const controller = new AbortController();
    const attempt = relaySession(chain, c, controller.signal).then(
      (session) => ({ controller, index, session }),
      () => ({ controller, index })
    );
    pending.set(controller, attempt);
  }
  try {
    while (pending.size) {
      const { controller, index, session } = await Promise.race(
        pending.values()
      );
      if (session) {
        try {
          signal.throwIfAborted();
          await publish(session, c, endpoints);
          signal.throwIfAborted();
          pending.delete(controller);
          relayTrace(index, 'bound');
          return session;
        } catch {
          session.close();
        }
      }
      relayTrace(index, session ? 'bind failed' : 'login failed');
      controller.abort();
      pending.delete(controller);
      signal.throwIfAborted();
    }
    throw new Error('No relay accepted the binding');
  } finally {
    signal.removeEventListener('abort', cancel);
    cancel();
  }
}

// Keep established bindings alive across relay restarts with a bounded retry rate.
export async function reverse(c) {
  checkBindings(c);
  const endpoints = reverseEndpoints(c);
  const controller = new AbortController();
  const { signal } = controller;
  let binding = await bindReverse(c, endpoints, signal);
  async function maintain() {
    while (!signal.aborted) {
      await binding.closed;
      if (signal.aborted) {
        break;
      }
      try {
        await delay(c.interval, undefined, { signal });
        binding = await bindReverse(c, endpoints, signal);
      } catch {
        continue;
      }
      if (signal.aborted) {
        binding.close();
      }
    }
    await binding.closed;
  }
  return {
    closed: maintain(),
    close() {
      controller.abort();
      binding.close();
    },
  };
}
