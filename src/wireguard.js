import { isIP } from 'node:net';
import { URL, URLSearchParams } from 'node:url';
import ip from 'ipaddr.js';
import { address, bounded, requireValue } from './config.js';

function key(value) {
  requireValue(
    /^[A-Za-z0-9+/]{43}=$/.test(value) &&
      Buffer.from(value, 'base64').toString('base64') === value,
    'WireGuard needs canonical base64 keys'
  );
  return value;
}
function prefixes(value) {
  requireValue(value, 'Supply WireGuard address and allowed IP prefixes');
  const list = value.split(',');
  for (const prefix of list) {
    ip.parseCIDR(prefix);
  }
  return list;
}
export function wireGuard(hop, tag) {
  const o = hop.options;
  requireValue(isIP(hop.host) && !hop.user, 'Use a numeric WireGuard peer');
  return {
    type: 'wireguard',
    tag,
    system: false,
    workers: 1,
    private_key: key(o.privateKey),
    address: prefixes(o.address),
    peers: [
      {
        address: hop.host,
        port: hop.port,
        public_key: key(o.publicKey),
        pre_shared_key: o.psk ? key(o.psk) : undefined,
        allowed_ips: prefixes(o.allowedIPs),
        persistent_keepalive_interval: o.keepalive
          ? bounded(o.keepalive)
          : undefined,
      },
    ],
  };
}
export function wireGuardLink(entry) {
  requireValue(
    !entry.system &&
      !entry.listen_port &&
      !entry.detour &&
      entry.peers?.length === 1,
    'Import one userspace WireGuard client peer per path'
  );
  const [peer] = entry.peers;
  requireValue(
    isIP(peer.address) && !peer.reserved,
    'Supply a numeric WireGuard peer without reserved bytes'
  );
  prefixes([entry.address].flat().join(','));
  prefixes([peer.allowed_ips].flat().join(','));
  const opts = new URLSearchParams({
    address: [entry.address].flat().join(','),
    privateKey: key(entry.private_key),
    publicKey: key(peer.public_key),
    allowedIPs: [peer.allowed_ips].flat().join(','),
  });
  if (peer.pre_shared_key) {
    opts.set('psk', key(peer.pre_shared_key));
  }
  if (peer.persistent_keepalive_interval) {
    opts.set('keepalive', peer.persistent_keepalive_interval);
  }
  return new URL(`wireguard://${address(peer.address)}:${peer.port}?${opts}`)
    .href;
}
