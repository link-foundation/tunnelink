import http from 'node:http';
import https from 'node:https';
import { requireValue } from './config.js';

const capacity = 16;
const limit = 64 * 1024;

// Event handlers retain the numeric ID only. Evicting a slow upload also drops
// its buffer. Replays use the fixed origin and never follow redirects.
export function inspector() {
  const entries = new Map();
  let sequence = 0;
  let active;
  function collect(id, data) {
    const item = entries.get(id);
    if (!item) {
      return;
    }
    if (item.bytes + data.length > limit) {
      entries.delete(id);
      return;
    }
    data.copy(item.buffer, item.bytes);
    item.bytes += data.length;
  }
  function finish(id, status) {
    const item = entries.get(id);
    if (item) {
      item.status = status;
      item.ms = Date.now() - item.start;
    }
  }
  function capture(req, res, origin, headers, timeout) {
    const id = ++sequence;
    if (entries.size === capacity) {
      entries.delete(entries.keys().next().value);
    }
    entries.set(id, {
      method: req.method,
      path: req.url,
      start: Date.now(),
      buffer: Buffer.alloc(limit),
      bytes: 0,
      origin,
      timeout,
      headers: Object.fromEntries(
        ['host', 'content-type', 'content-encoding', 'accept']
          .filter((key) => headers[key] !== undefined)
          .map((key) => [key, headers[key]])
      ),
    });
    req.on('data', (data) => collect(id, data));
    res.once('finish', () => {
      if (req.complete && req.readableEnded) {
        finish(id, res.statusCode);
      } else {
        entries.delete(id);
      }
    });
    res.once('close', () => {
      if (!res.writableFinished) {
        entries.delete(id);
      }
    });
  }
  function history() {
    const result = [];
    for (const [id, { method, status, bytes, ms }] of entries) {
      if (status) {
        result.push({ id, method, status, bytes, ms });
      }
    }
    return result;
  }
  async function replay(id) {
    const item = entries.get(id);
    requireValue(
      item?.status && !active,
      'Request unavailable or replay in progress'
    );
    const { origin, headers, path, method, bytes, buffer, timeout } = item;
    const client = origin.type === 'https' ? https : http;
    try {
      return await new Promise((resolve, reject) => {
        active = client.request(
          {
            hostname: origin.host,
            port: origin.port,
            method,
            path,
            agent: false,
            headers: { ...headers, 'content-length': bytes },
            signal: AbortSignal.timeout(timeout),
          },
          (response) => {
            response.destroy();
            resolve(response.statusCode);
          }
        );
        active.once('error', reject);
        active.end(buffer.subarray(0, bytes));
      });
    } finally {
      active = undefined;
    }
  }
  function clear() {
    entries.clear();
    active?.destroy(new Error('Replay canceled'));
  }
  return { capture, controls: { history, replay, clear } };
}
