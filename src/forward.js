import { isIP } from 'node:net';
import { spawn } from 'node:child_process';
import { address, endpoint, requireValue } from './config.js';

export function forwardInput(c) {
  const l = endpoint(c.listen);
  const t = endpoint(c.target);
  requireValue(
    ['tcp', 'udp'].includes(l.type) &&
      l.type === t.type &&
      isIP(l.host) &&
      isIP(t.host) &&
      !c.via.length &&
      !c.probe,
    'Rust forwarding requires direct numeric TCP or UDP endpoints'
  );
  const input = [
    l.type,
    `${address(l.host)}:${l.port}`,
    `${address(t.host)}:${t.port}`,
    c.timeout,
    ...c.allow.map((a) => `allow ${a}`),
    ...c.deny.map((a) => `deny ${a}`),
  ].join('\n');
  requireValue(Buffer.byteLength(input) <= 65536);
  return input;
}
export function nativeForward(c) {
  const input = forwardInput(c);
  const child = spawn('tunnelink-forward', [], {
    stdio: ['pipe', 'ignore', 'ignore'],
  });
  child.stdin.on('error', () => {});
  child.stdin.end(input);
  const closed = new Promise((resolve) => {
    child.once('error', () => resolve(-1));
    child.once('close', (code) => resolve(code));
  });
  return { closed, close: () => child.kill() };
}
