#!/usr/bin/env bash
# Disposable GitHub-hosted Linux runner. Never install a host service or route.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
test "$(uname -m)" = x86_64
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
cd "$root"
curl --fail --silent --show-error --location --retry 3 -o sing.tgz \
  https://github.com/SagerNet/sing-box/releases/download/v1.14.10/sing-box-1.14.10-linux-amd64.tar.gz
echo '735c69efe07748af75f29ab5cb6c75b233980cc8591cb8439b037e2d1d1d00ef  sing.tgz' | sha256sum --check
tar -xzf sing.tgz --strip-components=1 sing-box-1.14.10-linux-amd64/sing-box
curl --fail --silent --show-error --location --retry 3 -o xray.zip \
  https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip
echo 'b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82  xray.zip' | sha256sum --check
unzip -q xray.zip xray
chmod +x xray
curl --fail --silent --show-error --location --retry 3 -o caddy.tgz \
  https://github.com/caddyserver/caddy/releases/download/v2.11.9/caddy_2.11.9_linux_amd64.tar.gz
echo '5b8cb7faf8726a2028ad96a66e54e6e81e8f361bc6175e5d22bbd997cc5177fb  caddy.tgz' | sha256sum --check
tar -xzf caddy.tgz caddy
cd - >/dev/null
PATH="$root:$PATH" node experiments/sites-check.mjs --caddy
PATH="$root:$PATH" node experiments/cli-check.mjs --binary-rules
node experiments/service-check.mjs --systemd
# The separate mount hides the host resolver bus. No public traffic is possible.
sudo systemd-run --wait --pipe --collect --working-directory="$PWD" \
  --uid="$(id -u)" --gid="$(id -g)" \
  --property='AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE' \
  --property=PrivateNetwork=yes --property=TemporaryFileSystem=/run \
  --property=TemporaryFileSystem=/var/tmp:rw,mode=1777,size=4M --setenv=TMPDIR=/var/tmp \
  --property=ProtectSystem=strict --property=NoNewPrivileges=yes \
  --property='CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE' \
  --setenv="HOST_NETNS=$(readlink /proc/self/ns/net)" --setenv="PATH=$root:$PATH" "$(command -v node)" experiments/vpn-check.mjs --tun &
status=0
wait "$!" || status=$?
docker build --quiet --tag tunnelink-fixture:local - <<'DOCKER'
FROM busybox:1.37.0@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028
RUN mkdir /www && echo tunnelink > /www/index.html
CMD ["httpd", "-f", "-p", "8080", "-h", "/www"]
DOCKER
node experiments/secure-transport.mjs --docker
exit "$status"
