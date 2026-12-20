import assert from 'node:assert/strict';
import net from 'node:net';
import dgram from 'node:dgram';
import { once } from 'node:events';
import { setTimeout as delay } from 'node:timers/promises';
import { normalize, serve } from '../src/tunnelink.js';
import { take } from '../src/transport.js';

const host = '127.0.0.1';
async function origin(kind, name) {
  const server =
    kind === 'tcp'
      ? net.createServer((socket) => {
          socket.on('error', () => socket.destroy());
          socket.on('data', () => socket.write(name));
        })
      : dgram.createSocket('udp4');
  if (kind === 'udp') {
    server.on('message', (message, peer) =>
      server.send(name, peer.port, peer.address)
    );
    server.bind(0, host);
  } else {
    server.listen(0, host);
  }
  await once(server, 'listening');
  return server;
}
async function tcp(c, server, port, next) {
  const connect = async () => {
    const client = net.connect(port, host);
    client.on('error', () => client.destroy());
    client.setTimeout(3000, () => client.destroy());
    await once(client, 'connect');
    return client;
  };
  const request = async (client) => {
    client.write('hello');
    return (await take(client, 1)).toString();
  };
  const initial = await connect();
  try {
    assert.equal(await request(initial), 'a');
    assert.throws(() =>
      server.reload({ ...next, target: 'udp://127.0.0.1:42' })
    );
    assert.equal(await request(initial), 'a');
    const closed = once(initial, 'close');
    server.reload(next);
    await closed;
  } finally {
    initial.destroy();
  }
  const after = await connect();
  try {
    assert.equal(await request(after), 'b');
    server.reload({ ...c, deny: ['127.0.0.1/32'] });
    const refused = await connect();
    try {
      await assert.rejects(request(refused));
    } finally {
      refused.destroy();
    }
  } finally {
    after.destroy();
  }
}
async function udp(c, server, port, next) {
  const client = dgram.createSocket('udp4');
  async function request(timeout = 2000) {
    const reply = once(client, 'message');
    client.send('hello', port, host);
    const result = await Promise.race([
      reply,
      delay(timeout, null, { ref: false }),
    ]);
    return result?.[0].toString();
  }
  try {
    assert.equal(await request(), 'a');
    assert.throws(() =>
      server.reload({ ...next, target: 'tcp://127.0.0.1:42' })
    );
    assert.equal(await request(), 'a');
    server.reload(next);
    assert.equal(await request(), 'b');
    server.reload({ ...c, deny: ['127.0.0.1/32'] });
    assert.equal(await request(150), undefined);
  } finally {
    client.close();
  }
}
export async function checkReload() {
  for (const kind of ['tcp', 'udp']) {
    const first = await origin(kind, 'a');
    const second = await origin(kind, 'b');
    const temp = await origin(kind, '');
    const port = temp.address().port;
    const url = (n) => `${kind}://${host}:${n}`;
    await new Promise((resolve) => temp.close(resolve));
    const c = normalize({
      listen: url(port),
      target: url(first.address().port),
    });
    const next = { ...c, target: url(second.address().port) };
    const handle = await serve(c);
    try {
      for (const extra of [
        { listen: next.target },
        { engine: 'rust' },
        { hostname: 'other.example.org' },
        { target: `${kind}://user@localhost:3000` },
      ]) {
        assert.throws(() => handle.reload({ ...next, ...extra }));
      }
      await (kind === 'tcp' ? tcp : udp)(c, handle, port, next);
    } finally {
      handle.close();
      first.close();
      second.close();
    }
    assert.throws(() => handle.reload(next));
  }
  console.log(
    'Verified TCP and UDP target reload, rollback and source revocation'
  );
}
