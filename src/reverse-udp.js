import dgram from 'node:dgram';
import { isIPv6 } from 'node:net';
import { allowed } from './config.js';
import { take } from './transport.js';

// A distinct SSH bind name prevents pairing a framed datagram channel with
// a plain TCP forward. Both sides of a UDP binding must run Tunnelink.
export function bindAddress(remote) {
  return remote.type === 'udp' ? `udp@${remote.host}` : remote.host;
}

function datagram(host) {
  return dgram.createSocket(isIPv6(host) ? 'udp6' : 'udp4');
}

// One SSH channel per source address and port. Each packet has a two-byte
// network-order length, including zero-length payloads. Drop on backpressure.
function framed(channel, receive, close) {
  let blocked = false;
  channel.on('drain', () => {
    blocked = false;
  });
  channel.once('error', close).once('close', close);
  async function read() {
    for (;;) {
      const length = (await take(channel, 2)).readUInt16BE();
      receive(await take(channel, length));
    }
  }
  read().catch(close);
  return (data) => {
    if (!blocked && channel.writable) {
      const size = Buffer.alloc(2);
      size.writeUInt16BE(data.length);
      blocked = !channel.write(Buffer.concat([size, data]));
    }
  };
}

export function relayUDP(client, remote, c) {
  const server = datagram(remote.host);
  const peers = new Map();
  server.on('close', () => {
    for (const peer of peers.values()) {
      peer.close();
    }
  });
  server.on('message', (data, peer) => {
    if (!allowed(c, peer.address)) {
      return;
    }
    const key = `${peer.address}:${peer.port}`;
    const existing = peers.get(key);
    if (existing) {
      existing.send(data);
      return;
    }
    if (peers.size >= 128) {
      return;
    }
    const queue = [data];
    let channel;
    const timer = setTimeout(close, c.timeout);
    const state = {
      close,
      send(packet) {
        if (queue.length < 8) {
          queue.push(packet);
        }
      },
    };
    function close() {
      if (peers.get(key) === state) {
        peers.delete(key);
        clearTimeout(timer);
        channel?.destroy();
      }
    }
    peers.set(key, state);
    client.forwardOut(
      bindAddress(remote),
      remote.port,
      peer.address,
      peer.port,
      (error, stream) => {
        if (error) {
          close();
          return;
        }
        if (peers.get(key) !== state) {
          stream.destroy();
          return;
        }
        channel = stream;
        const write = framed(
          channel,
          (packet) => {
            if (peers.get(key) === state) {
              timer.refresh();
              server.send(packet, peer.port, peer.address, (err) => {
                if (err) {
                  close();
                }
              });
            }
          },
          close
        );
        state.send = (packet) => {
          timer.refresh();
          write(packet);
        };
        for (const packet of queue) {
          state.send(packet);
        }
        queue.length = 0;
      }
    );
  });
  return server;
}

export function agentUDP(channel, target, timeout) {
  const socket = datagram(target.host);
  const timer = setTimeout(close, timeout);
  let closed = false;
  function close() {
    if (!closed) {
      closed = true;
      clearTimeout(timer);
      channel.destroy();
      socket.close();
    }
  }
  channel.once('error', close).once('close', close);
  socket.once('error', close);
  socket.connect(target.port, target.host, () => {
    if (closed) {
      return;
    }
    const write = framed(
      channel,
      (packet) => {
        if (!closed) {
          timer.refresh();
          socket.send(packet);
        }
      },
      close
    );
    socket.on('message', (packet) => {
      timer.refresh();
      write(packet);
    });
  });
}
