import http from 'node:http';
import https from 'node:https';
import { once } from 'node:events';
import { address, allowed, normalize, requireValue } from './config.js';
import { inspector } from './inspector.js';
import { originPool } from './origins.js';
import { webOrigins } from './sites.js';
import { credentials, equal, trustedClient } from './transport.js';

// Strip hop-specific fields in both directions. Never trust a client's
// forwarding chain or expose credentials consumed at the edge to the app.
function filtered(headers) {
  const remove = new Set([
    'connection',
    'keep-alive',
    'proxy-authenticate',
    'proxy-authorization',
    'proxy-connection',
    'te',
    'trailer',
    'transfer-encoding',
    'upgrade',
    ...(headers.connection ?? '')
      .toLowerCase()
      .split(',')
      .map((v) => v.trim()),
  ]);
  return Object.fromEntries(
    Object.entries(headers).filter(([key]) => !remove.has(key))
  );
}
function status(req, c, listen, origin) {
  if (!allowed(c, req.socket.remoteAddress)) {
    return 403;
  }
  if (!origin) {
    return 421;
  }
  if (
    !trustedClient(c, req.socket, req.headers.host.split(':')[0].toLowerCase())
  ) {
    return 403;
  }
  if (!req.url.startsWith('/') || req.url.startsWith('//')) {
    return 400;
  }
  if (listen.user) {
    const expected = Buffer.from(`${listen.user}:${listen.password}`).toString(
      'base64'
    );
    if (
      !equal(
        Buffer.from(req.headers.authorization ?? ''),
        Buffer.from(`Basic ${expected}`)
      )
    ) {
      return 401;
    }
  }
  return 0;
}
function headersFor(req, listen, origin) {
  const headers = filtered(req.headers);
  for (const key of Object.keys(headers)) {
    if (
      key === 'forwarded' ||
      key.startsWith('x-forwarded-') ||
      key === 'x-real-ip'
    ) {
      delete headers[key];
    }
  }
  if (listen.user) {
    delete headers.authorization;
  }
  headers.host = `${address(origin.host)}:${origin.port}`;
  headers['x-forwarded-host'] = req.headers.host;
  headers['x-forwarded-proto'] = listen.type;
  headers['x-forwarded-for'] = req.socket.remoteAddress;
  return headers;
}

function upgrade(socket, head, response, upstream, data) {
  if (
    response.headers.upgrade?.toLowerCase() !== 'websocket' ||
    socket.destroyed
  ) {
    socket.destroy();
    upstream.destroy();
    return;
  }
  const headers = filtered(response.headers);
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n'
  );
  for (const [name, values] of Object.entries(headers)) {
    for (const value of [values].flat()) {
      socket.write(`${name}: ${value}\r\n`);
    }
  }
  socket.write('\r\n');
  socket.write(data);
  upstream.write(head);
  upstream
    .on('error', () => socket.destroy())
    .on('close', () => socket.destroy());
  socket.on('close', () => upstream.destroy());
  socket.pipe(upstream).pipe(socket);
}

function routes(c, listen) {
  const map = webOrigins(c, listen);
  const secure = listen.type === 'https';
  requireValue(
    secure || ![c.ca, c.cert, c.key].some(Boolean),
    'Certificate settings require an HTTPS listener'
  );
  requireValue(!secure || (c.cert && c.key), 'HTTPS requires cert and key');
  requireValue(
    !listen.user || (secure && listen.password),
    'Use HTTPS and a password for access control'
  );
  return {
    start() {
      for (const [name, targets] of [...map]) {
        const pool = originPool(targets, c);
        map.set(name, pool);
        map.set(`${name}:${listen.port}`, pool);
      }
    },
    get(host) {
      return map.get(host);
    },
    close() {
      for (const pool of new Set(map.values())) {
        pool.close();
      }
    },
  };
}
export async function ingress(c, listen, inspect) {
  const recorder = inspect ? inspector() : undefined;
  let origins = routes(c, listen);
  const secure = listen.type === 'https';
  const server = secure
    ? https.createServer({
        ...credentials(c),
        requestCert: Boolean(c.ca),
        rejectUnauthorized: true,
        handshakeTimeout: c.timeout,
      })
    : http.createServer();
  const sockets = new Set();
  server.on('connection', (socket) => {
    sockets.add(socket);
    socket
      .on('error', () => socket.destroy())
      .once('close', () => sockets.delete(socket));
  });

  async function dispatch(req, res, head) {
    const current = origins;
    const socket = req.socket;
    const fail = (code) => {
      if (process.env.TUNNELINK_DEBUG === '1') {
        console.error('Tunnelink web request refused', code);
      }
      if (!res) {
        socket.end(
          `HTTP/1.1 ${code} ${http.STATUS_CODES[code]}\r\nConnection: close\r\n\r\n`
        );
      } else if (res.headersSent) {
        res.destroy();
      } else {
        if (code === 401) {
          res.setHeader('WWW-Authenticate', 'Basic realm="Tunnelink"');
        }
        res.writeHead(code, { connection: 'close' }).end();
      }
    };
    const pool = current.get(req.headers.host?.toLowerCase());
    const refusal = status(req, c, listen, pool);
    if (refusal) {
      return fail(refusal);
    }
    const origin = await pool.select();
    if (socket.destroyed || current !== origins) {
      return;
    }
    if (!origin) {
      return fail(503);
    }
    const headers = headersFor(req, listen, origin);
    if (!res) {
      if (
        req.method !== 'GET' ||
        req.headers.upgrade?.toLowerCase() !== 'websocket'
      ) {
        return fail(400);
      }
      headers.connection = 'Upgrade';
      headers.upgrade = 'websocket';
    }
    const client = origin.type === 'https' ? https : http;
    const upstream = client.request({
      hostname: origin.host,
      port: origin.port,
      method: req.method,
      path: req.url,
      headers,
      agent: false,
      timeout: c.timeout,
    });
    upstream.on('timeout', () => upstream.destroy());
    upstream.on('error', () => fail(502));
    upstream.on('response', (response) => {
      if (!res) {
        response.destroy();
        fail(502);
        return;
      }
      response.on('error', () => res.destroy());
      res.writeHead(response.statusCode, filtered(response.headers));
      response.pipe(res);
    });
    if (res) {
      res.once('close', () => upstream.destroy());
      recorder?.capture(req, res, origin, headers, c.timeout);
      req.pipe(upstream);
    } else {
      upstream.on('upgrade', (response, peer, data) =>
        upgrade(socket, head, response, peer, data)
      );
      upstream.end();
    }
  }
  server.on('request', (req, res) => dispatch(req, res));
  server.on('upgrade', (req, socket, head) => dispatch(req, null, head));
  server.listen(listen.port, listen.host);
  await once(server, 'listening');
  origins.start();
  let closed = false;
  return {
    inspector: recorder?.controls,
    reload(input) {
      requireValue(!closed);
      const next = normalize(input);
      requireValue(
        ['listen', 'ca', 'key', 'cert'].every((key) => c[key] === next[key]),
        'Restart to change the listener or TLS settings'
      );
      requireValue(
        !c.client || next.client,
        'Restart to remove client restrictions'
      );
      const updated = routes(next, listen);
      recorder?.controls.clear();
      updated.start();
      origins.close();
      origins = updated;
      c = next;
      // Revoke open upgrades and keep-alive connections under the previous policy.
      for (const socket of sockets) {
        socket.destroy();
      }
    },
    close() {
      if (closed) {
        return;
      }
      closed = true;
      origins.close();
      recorder?.controls.clear();
      server.close();
      for (const socket of sockets) {
        socket.destroy();
      }
    },
  };
}
