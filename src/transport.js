import net from 'node:net';
import tls from 'node:tls';
import { readFileSync } from 'node:fs';
import { createHash, timingSafeEqual } from 'node:crypto';
import { once } from 'node:events';
import ip from 'ipaddr.js';
import { address, endpoint, requireValue } from './config.js';

const bytes = (...values) => Buffer.from(values);
const join = (...items) => Buffer.concat(items);
const word = (port) => bytes(port >> 8, port & 255);
export const equal = (a, b) => a.length === b.length && timingSafeEqual(a, b);
export function uuid(value) {
  requireValue(
    /^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i.test(value),
    'Invalid VLESS UUID'
  );
  return Buffer.from(value.replaceAll('-', ''), 'hex');
}

// Pull only the handshake bytes. Leave any pipelined application data in the stream.
export async function take(stream, n) {
  if (!n) {
    return Buffer.alloc(0);
  }
  const chunks = [];
  let remaining = n;
  for (;;) {
    // Consume a short fragment before rearming readable. Waiting for all n
    // bytes while a fragment is buffered can starve the next network read.
    const data = stream.read(
      Math.min(stream.readableLength || remaining, remaining)
    );
    if (data) {
      remaining -= data.length;
      chunks.push(data);
      if (!remaining) {
        return chunks.length === 1 ? data : Buffer.concat(chunks, n);
      }
      continue;
    }
    requireValue(
      !stream.destroyed && !stream.readableEnded,
      'Incomplete handshake'
    );
    await new Promise((resolve, reject) => {
      const done = () => {
        stream.off('readable', done);
        stream.off('close', done);
        stream.off('end', done);
        stream.off('error', fail);
        resolve();
      };
      const fail = (err) => {
        reject(err);
        done();
      };
      stream
        .once('readable', done)
        .once('close', done)
        .once('end', done)
        .once('error', fail);
    });
  }
}
export async function httpHeader(stream) {
  const buf = Buffer.alloc(16384);
  for (let i = 0; i < buf.length; i++) {
    buf[i] = (await take(stream, 1))[0];
    if (i >= 3 && buf.readUInt32BE(i - 3) === 0x0d0a0d0a) {
      return buf.toString('latin1', 0, i + 1);
    }
  }
  throw new Error('Header too large');
}

function encodeHost(host, vless) {
  const family = net.isIP(host);
  if (family) {
    return join(
      bytes(family === 4 ? 1 : vless ? 3 : 4),
      Buffer.from(ip.parse(host).toByteArray())
    );
  }
  requireValue(host.length <= 255);
  return join(bytes(vless ? 2 : 3, host.length), Buffer.from(host));
}
async function decodeHost(stream, kind, vless) {
  if (kind === (vless ? 2 : 3)) {
    return (await take(stream, (await take(stream, 1))[0])).toString();
  }
  requireValue(kind === 1 || kind === (vless ? 3 : 4));
  return ip
    .fromByteArray([...(await take(stream, kind === 1 ? 4 : 16))])
    .toString();
}
async function socks(stream, hop, to) {
  const method = hop.user ? 2 : 0;
  stream.write(bytes(5, 1, method));
  requireValue(equal(await take(stream, 2), bytes(5, method)));
  if (method === 2) {
    const user = Buffer.from(hop.user);
    const password = Buffer.from(hop.password);
    requireValue(
      user.length <= 255 && password.length && password.length <= 255
    );
    stream.write(
      join(bytes(1, user.length), user, bytes(password.length), password)
    );
    requireValue(
      equal(await take(stream, 2), bytes(1, 0)),
      'SOCKS authentication failed'
    );
  }
  stream.write(join(bytes(5, 1, 0), encodeHost(to.host, false), word(to.port)));
  const response = await take(stream, 4);
  requireValue(response[0] === 5 && response[1] === 0);
  await decodeHost(stream, response[3], false);
  await take(stream, 2);
}
async function connectHttp(stream, hop, to) {
  const authority = `${address(to.host)}:${to.port}`;
  const auth = hop.user
    ? `Proxy-Authorization: Basic ${Buffer.from(`${hop.user}:${hop.password}`).toString('base64')}\r\n`
    : '';
  stream.write(
    `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n${auth}\r\n`
  );
  requireValue(
    /^HTTP\/1\.[01] 2\d\d /.test(await httpHeader(stream)),
    'CONNECT refused'
  );
}
async function vless(stream, hop, to) {
  requireValue(
    !hop.options.flow &&
      (!hop.options.type || hop.options.type === 'tcp') &&
      ['tls', undefined].includes(hop.options.security),
    'Use sing-box for REALITY, transports or flow'
  );
  stream.write(
    join(
      bytes(0),
      uuid(hop.user),
      bytes(0, 1),
      word(to.port),
      encodeHost(to.host, true)
    )
  );
  const response = await take(stream, 2);
  requireValue(response[0] === 0);
  await take(stream, response[1]);
}
async function socksGreeting(stream, user, password) {
  const hello = await take(stream, 2);
  const method = user ? 2 : 0;
  requireValue(
    hello[0] === 5 && (await take(stream, hello[1])).includes(method)
  );
  stream.write(bytes(5, method));
  if (method === 2) {
    const auth = await take(stream, 2);
    requireValue(auth[0] === 1);
    const name = await take(stream, auth[1]);
    const secret = await take(stream, (await take(stream, 1))[0]);
    requireValue(
      equal(name, Buffer.from(user)) && equal(secret, Buffer.from(password)),
      'SOCKS authentication failed'
    );
    stream.write(bytes(1, 0));
  }
}
export async function incoming(stream, listener) {
  const { type, user, password } = listener;
  if (type === 'socks5') {
    await socksGreeting(stream, user, password);
    const request = await take(stream, 4);
    requireValue(request[0] === 5 && request[1] === 1);
    const host = await decodeHost(stream, request[3], false);
    return {
      host,
      port: (await take(stream, 2)).readUInt16BE(),
      reply: bytes(5, 0, 0, 1, 0, 0, 0, 0, 0, 0),
    };
  }
  if (type === 'vless') {
    const request = await take(stream, 18);
    requireValue(
      request[0] === 0 && equal(request.subarray(1, 17), uuid(user))
    );
    await take(stream, request[17]);
    const command = await take(stream, 4);
    requireValue(command[0] === 1);
    return {
      host: await decodeHost(stream, command[3], true),
      port: command.readUInt16BE(1),
      reply: bytes(0, 0),
    };
  }
  const request = await httpHeader(stream);
  const match = /^CONNECT ([^\s/@?#]+:\d+) HTTP\/1\.[01]\r\n/.exec(request);
  requireValue(match);
  if (user) {
    const token =
      /\r\nProxy-Authorization: Basic ([^\r\n]+)/i.exec(request)?.[1] ?? '';
    requireValue(
      equal(Buffer.from(token, 'base64'), Buffer.from(`${user}:${password}`))
    );
  }
  return {
    ...endpoint(`tcp://${match[1]}`),
    reply: 'HTTP/1.1 200 Connection Established\r\n\r\n',
  };
}
export async function login(stream, hop, c) {
  const { Client } = await import('ssh2').then((m) => m.default);
  const client = new Client();
  client.on('error', () => stream.destroy());
  stream.on('close', () => client.end());
  requireValue(hop.options.pin && hop.user, 'SSH requires user and pin');
  const ready = once(client, 'ready');
  const closed = new Promise((resolve) =>
    client.once('close', () => resolve(false))
  );
  client.connect({
    sock: stream,
    username: hop.user,
    password: hop.password || undefined,
    privateKey: c.identity ? readFileSync(c.identity) : undefined,
    readyTimeout: c.timeout,
    keepaliveInterval: c.interval,
    hostVerifier: (key) =>
      createHash('sha256').update(key).digest('base64').replace(/=+$/, '') ===
      hop.options.pin.replace(/^SHA256:/, ''),
  });
  requireValue(
    await Promise.race([ready, closed]),
    'SSH session closed before login'
  );
  return client;
}
async function tunnel(stream, hop, to, c) {
  if (hop.type === 'ssh') {
    const client = await login(stream, hop, c);
    return new Promise((resolve, reject) =>
      client.forwardOut('127.0.0.1', 0, to.host, to.port, (err, channel) =>
        err ? reject(err) : resolve(channel)
      )
    );
  }
  const protocol = new Map([
    ...(c.adapters ?? []),
    ['http', connectHttp],
    ['https', connectHttp],
    ['socks5', socks],
    ['vless', vless],
  ]).get(hop.type);
  requireValue(protocol, 'Unsupported hop');
  return (await protocol(stream, hop, to)) ?? stream;
}
export function trustedClient(c, socket, name) {
  if (!c.client) {
    return true;
  }
  const raw = socket.authorized && socket.getPeerCertificate?.()?.raw;
  if (!raw) {
    return false;
  }
  const fingerprint = createHash('sha256').update(raw).digest('hex');
  return c.client.some(
    ([id, ...hosts]) =>
      id === fingerprint && (name ? hosts.includes(name) : !hosts.length)
  );
}
export function credentials(c) {
  return Object.fromEntries(
    ['ca', 'key', 'cert']
      .filter((key) => c[key])
      .map((key) => [key, readFileSync(c[key])])
  );
}
export async function dial(chain, to, c, signal) {
  signal?.throwIfAborted();
  const steps = [...chain.map(endpoint), to];
  requireValue(
    steps.every(
      (hop) => hop.type !== 'https' || hop.options.useSystemCA !== 'false'
    ),
    'Bundled proxy roots require Xray'
  );
  const first = steps[0];
  const socket = net.connect({
    host: first.host,
    port: first.port,
    allowHalfOpen: first.type === 'tcp',
  });
  const timer = setTimeout(
    () => socket.destroy(new Error('Connection timed out')),
    c.timeout
  );
  const watch = (stream) => {
    stream.on('error', () => socket.destroy());
    stream.on('close', () => socket.destroy());
    if (stream !== socket) {
      stream.once('end', () => socket.destroy());
    }
    return stream;
  };
  let stream = watch(socket);
  if (signal) {
    const abort = () => socket.destroy(new Error('Connection cancelled'));
    signal.addEventListener('abort', abort, { once: true });
    socket.once('close', () => signal.removeEventListener('abort', abort));
  }
  try {
    await once(socket, 'connect');
    for (const [index, hop] of steps.entries()) {
      if (['https', 'vless', 'tls'].includes(hop.type)) {
        const name = hop.options.sni ?? hop.host;
        stream = watch(
          tls.connect({
            socket: stream,
            ...credentials(c),
            servername: net.isIP(name) ? undefined : name,
            host: name,
            rejectUnauthorized: true,
          })
        );
        await once(stream, 'secureConnect');
      }
      if (index < steps.length - 1) {
        const next = await tunnel(stream, hop, steps[index + 1], c);
        if (next !== stream) {
          stream = watch(next);
        }
      }
    }
    return stream;
  } catch (error) {
    socket.destroy();
    throw error;
  } finally {
    clearTimeout(timer);
  }
}
