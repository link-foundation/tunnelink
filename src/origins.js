import http from 'node:http';
import https from 'node:https';

function check(origin, timeout, signal) {
  const client = origin.type === 'https' ? https : http;
  return new Promise((resolve) => {
    const request = client.request({
      hostname: origin.host,
      port: origin.port,
      method: 'HEAD',
      agent: false,
      signal,
    });
    const timer = setTimeout(
      () => request.destroy(new Error('Origin timeout')),
      timeout
    );
    const done = (ok) => {
      clearTimeout(timer);
      resolve(ok);
    };
    request.once('error', () => done(false));
    request.once('response', (response) => {
      done(response.statusCode >= 200 && response.statusCode < 400);
      response.destroy();
    });
    request.end();
  });
}

export function testOrigins(groups, timeout) {
  return Promise.all(
    [...groups.values()].flat().map(async (origin, index) => {
      const start = Date.now();
      const ok = await check(origin, timeout);
      return { index, ok, ms: Date.now() - start, failures: ok ? 0 : 2 };
    })
  );
}

// Probes are independent per replica. Never retry an application request,
// even on a socket error, since the origin may have processed the body.
export function originPool(targets, { interval, timeout }) {
  if (targets.length === 1) {
    return { select: () => targets[0], close() {} };
  }
  const replicas = targets.map((origin) => ({ origin, ok: false }));
  let cursor = 0;
  let closed = false;
  let ready;
  const warm = new Promise((resolve) => {
    ready = resolve;
  });
  async function sample(replica) {
    if (replica.pending) {
      return;
    }
    const controller = new AbortController();
    replica.pending = controller;
    try {
      replica.ok = await check(replica.origin, timeout, controller.signal);
      if (replica.ok) {
        ready();
      }
    } catch {
      replica.ok = false;
    } finally {
      replica.pending = null;
    }
  }
  Promise.all(replicas.map(sample)).then(ready);
  const timer = globalThis.setInterval(
    () => replicas.forEach(sample),
    interval
  );
  return {
    async select() {
      await warm;
      if (closed) {
        return;
      }
      for (let i = 0; i < replicas.length; i++) {
        const replica = replicas[cursor];
        cursor = (cursor + 1) % replicas.length;
        if (replica.ok) {
          return replica.origin;
        }
      }
    },
    close() {
      closed = true;
      globalThis.clearInterval(timer);
      ready();
      for (const replica of replicas) {
        replica.pending?.abort();
      }
    },
  };
}
