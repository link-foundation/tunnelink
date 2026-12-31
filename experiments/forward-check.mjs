import { checkReload } from './reload-check.mjs';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import net from 'node:net';
import dgram from 'node:dgram';
import { setTimeout as delay } from 'node:timers/promises';
import { normalize, serve } from '../src/tunnelink.js';
import { forwardInput } from '../src/forward.js';
import { take } from '../src/transport.js';

const host = '127.0.0.1';
const engine = process.argv.includes('--rust') ? { engine: 'rust' } : {};
const endpoint = (kind, port) => `${kind}://${host}:${port}`;
async function listen(kind) {
  const server =
    kind === 'tcp'
      ? net.createServer((socket) => socket.pipe(socket))
      : dgram.createSocket('udp4');
  if (kind === 'tcp') {
    server.listen(0, host);
  } else {
    server.on('message', (data, r) => server.send(data, r.port, r.address));
    server.bind(0, host);
  }
  await once(server, 'listening');
  return server;
}
async function tcp(port, denied) {
  const client = net.connect(port, host);
  try {
    await once(client, 'connect');
    client.write('hello');
    const result = take(client, 5);
    if (denied) {
      await assert.rejects(result);
    } else {
      assert.equal((await result).toString(), 'hello');
    }
  } finally {
    client.destroy();
  }
}
// A request framed by EOF needs the read side to outlive the write side.
async function halfClose() {
  const origin = net.createServer({ allowHalfOpen: true }, (socket) => {
    socket.on('error', () => socket.destroy());
    let request = '';
    socket.on('data', (data) => {
      request += data;
    });
    socket.on('end', () => socket.end(request === 'request' ? 'reply' : ''));
  });
  origin.listen(0, host);
  await once(origin, 'listening');
  const temp = await listen('tcp');
  const port = temp.address().port;
  await new Promise((resolve) => temp.close(resolve));
  let client;
  let handle;
  try {
    handle = await serve(
      normalize({
        ...engine,
        listen: endpoint('tcp', port),
        target: endpoint('tcp', origin.address().port),
      })
    );
    if (handle.closed) {
      await delay(150);
    }
    client = net.connect(port, host);
    client.setTimeout(2500, () => client.destroy());
    await once(client, 'connect');
    client.end('request');
    assert.equal((await take(client, 5)).toString(), 'reply');
    console.log('Verified TCP reply after client half-close');
  } finally {
    client?.destroy();
    handle?.close();
    await handle?.closed;
    origin.close();
  }
}
async function udp(port, denied) {
  const client = dgram.createSocket('udp4');
  try {
    const pending = once(client, 'message');
    client.send(Buffer.from('hello'), port, host);
    const reply = await Promise.race([
      pending,
      delay(denied ? 100 : 1500, null, { ref: false }),
    ]);
    if (denied) {
      assert.equal(reply, null);
    } else {
      assert.equal(reply[0].toString(), 'hello');
    }
  } finally {
    client.close();
  }
}
for (const kind of ['tcp', 'udp']) {
  const origin = await listen(kind);
  try {
    for (const denied of [false, true]) {
      const temp = await listen(kind);
      const port = temp.address().port;
      await new Promise((resolve) => temp.close(resolve));
      const config = normalize({
        ...engine,
        listen: endpoint(kind, port),
        target: endpoint(kind, origin.address().port),
        deny: denied ? ['127.0.0.1/32'] : [],
      });
      assert.throws(() =>
        forwardInput({ ...config, via: [['ssh://example.invalid:22']] })
      );
      assert.throws(() =>
        forwardInput({ ...config, target: 'https://example.invalid' })
      );
      const handle = await serve(config);
      try {
        if (handle.closed) {
          await Promise.race([
            delay(150),
            handle.closed.then(() => assert.fail('native server exited')),
          ]);
        }
        await (kind === 'tcp' ? tcp : udp)(port, denied);
      } finally {
        handle.close();
        await handle.closed;
      }
    }
  } finally {
    origin.close();
  }
}
await halfClose();
console.log('TCP and UDP allow, deny, refusal and reply checks passed');
if (!engine.engine) {
  await checkReload();
}
