# Tunnelink

Define a gateway in Links Notation, try each configured route and forward traffic over working paths. Run the native listener under Bun or Node, use the Rust forwarder for direct TCP or UDP, or export configuration for existing tools.

## Quick Start

With Node 24, npm and Bun installed, run the following from the checkout. The example expects a service on loopback port 3000. Use only endpoints you control or have permission to test.

```sh
npm ci
bun bin/tunnelink.js docs
bun bin/tunnelink.js diagnose --config examples/loopback.lenv
bun bin/tunnelink.js test --config examples/loopback.lenv
bun bin/tunnelink.js serve --config examples/loopback.lenv
```

Connect to loopback port 8080. Stop the listener with Ctrl+C. The installed command is `tunnelink`. Run `tunnelink tui` for the terminal menu or `tunnelink docs via` for offline help. `--explain` also displays the reference.

## Configuration

`.lenv` in the current directory is the default. `--config FILE` selects a different source. CLI options replace the corresponding field, including repeated lists. Quote URIs containing colons in Links Notation. Keep private files out of version control.

```text
listen: 'tcp://127.0.0.1:8080'
target: 'tcp://app.internal:3000'
probe: 'https://health.internal:443/ready'
allow: 127.0.0.0/8 '::1/128'
deny: 127.0.0.2/32
via: 'socks5://gateway.internal:1080' 'https://proxy.internal:443'
via: 'ssh://operator@bastion.internal:22?pin=REPLACE_WITH_URL_ENCODED_SHA256_FINGERPRINT'
identity: /path/to/private-key
timeout: 4000
interval: 15000
```

Each `via` row describes one candidate path, with hops in connection order. On the CLI use `--via URI,URI` and repeat for alternatives. With no paths the target is direct. Native listeners probe paths concurrently. A successful candidate can serve immediately. The pool rotates equally healthy candidates, penalizes failures and retries another route when opening a connection fails. Established streams cannot move between servers. Choose an HTTP or HTTPS probe that returns a 2xx or 3xx HEAD response for a data-plane check. TCP tests connection establishment. UDP sends the text `tunnelink` and expects a datagram back. A failed test exits nonzero and reports indexes, latency and availability. A failure alone cannot identify network filtering.

For automatic switching between SSH and HTTPS CONNECT, copy [protocol-failover.lenv](examples/protocol-failover.lenv). Replace the hosts, key paths and independently verified SSH fingerprint. Both proxies must allow the same application target. Use `tunnelink test --config protocol-failover.lenv` to check both paths, then `tunnelink serve --config protocol-failover.lenv`. Both healthy paths can carry new connections. When neither works, forwarding fails closed until a probe succeeds. Run `node experiments/secure-transport.mjs` for a loopback demonstration that shuts down and restores the proxies.

### Listeners and policy

- `tcp` and `udp` map the listener port to one target. Direct TCP supports a client half-close, so applications can finish sending a request with EOF and still read the reply. Use direct UDP for this listener. Reverse UDP uses an SSH listener as described below. `tls` terminates TLS using `key` and `cert`. Add a `ca` to require client certificates. The same credential paths apply to outbound TLS. A fixed TCP or TLS listener can front a web application. TCP, UDP and TLS listeners reject URI credentials. Put logins on supported listeners and proxy hops. Do not put credentials in the target, probe, reverse bind or destination list.
- `http` and `https` accept CONNECT. Listener user information enables Basic authentication. Use HTTPS for credentials. `socks5` accepts CONNECT and requires username/password authentication when listener credentials are configured. SOCKS5 authentication is cleartext, so protect the transport. `vless` uses a UUID in the URI user field and TLS. Native VLESS supports TCP over ordinary TLS. Select a VPN engine for REALITY, Vision or WebSocket.
- `ssh` accepts public-key forwarding with server `key` and authorized `clientKey`. If the SSH listener URI specifies a username, the client must also use that name. SSH clients verify the independently obtained SHA256 host key fingerprint in `pin`. Set `identity` for private-key login. `reverse` opens the configured remote TCP address on the final SSH hop and forwards connections to `target`. A Tunnelink SSH server must explicitly configure that same `reverse` address.
- `deny` takes precedence over `allow`. Default access is loopback only. Proxy destinations must match the configured `target` or a member of `destinations` by host and port. Use distinct listeners and policies at each trust boundary. Run multiple instances for separate traffic classes.
- For a Docker application set `image`, `containerPort`, a TCP target on 127.0.0.1 and a mutual TLS listener. `container --apply` runs Docker with dropped capabilities, publishing the application port on host loopback only. Trust the Docker host and its local users. This is not a sandbox for malicious images.

### Route selected native destinations directly

Run `tunnelink diagnose --config examples/split-routing.lenv` to preview [a split SOCKS5 route](examples/split-routing.lenv). In `nativeRoutes`, the target and the two destinations appear in order. Loopback and the internal name go directly. The third address uses the pool. Replace the example addresses and health probe with endpoints you control before serving.

Native TCP, TLS, SOCKS5, HTTP(S) CONNECT, VLESS and SSH stream forwarding honor `direct` and `domains` **after** checking access. A direct exception grants no additional destination. CIDRs apply to numeric addresses. Domain rules match the name supplied in the authorized configuration without resolving it for comparison. `example.org` includes its subdomains, `.example.org` matches only subdomains and `full:example.org` matches just that name. Use `keyword:dept` only when a substring anywhere in the name should bypass the pool, including in `mydeptapp.invalid`. Direct connections use the local resolver for names. Review imported exceptions before starting a native listener.

Direct destinations remain reachable during a pool outage. Other destinations fail closed. When the target is direct, set a separate `probe` for any pooled destinations and for `test`. Only the explicit probe is then sent down each path. Check startup and live policy changes with the native split routing tests. The diagnostic preview describes policy. It cannot establish reachability or the operating system's eventual route.

### Restrict client certificates

For a native TLS, HTTPS or VLESS listener, set `cert`, `key` and `ca` to require mutual TLS. By default any client certificate verified against that CA satisfies this check. To limit access to individual certificates, add one `client` row per permitted leaf certificate. Obtain the SHA-256 fingerprint independently with `openssl x509 -in client.crt -noout -fingerprint -sha256`. Copy the hex digits after the equals sign. Quote fingerprints that include colons.

- For fixed TLS, HTTPS CONNECT and VLESS, use `client: SHA256` or `--client SHA256`. This also works for the TLS gateway in `container --apply`.
- For web publishing, list the exact permitted hostnames after the fingerprint. See [clients.lenv](examples/publish/clients.lenv) and replace both example fingerprints. The CLI form is `--client SHA256,app.example.org,hooks.example.org`. Unlisted certificates and sites without an authorized client are denied. CIDR rules and any Basic authentication still apply.
- Rotate certificates by briefly listing both fingerprints, then removing the previous one. Removing all client restrictions requires a restart. Protect the file like other private configuration. External tool exports refuse this policy because they cannot reproduce it. Use private Links Notation, JSON, YAML or XML for storage or review.

### Reload routes and access rules

Run `tunnelink serve --config gateway.lenv --watch` or call `handle.reload(normalize(input))`. The watcher polls once per second. Replace files atomically. The native TCP, UDP, TLS, SOCKS5, HTTP(S) and VLESS listeners validate updates before applying them. A successful reload disconnects existing clients, clears UDP peer mappings and starts fresh path checks where applicable. A rejected update retains the previous configuration. Validation cannot guarantee that a new target is reachable. Restart for changes to the listening address, listener credentials, certificate files or mode. SSH, reverse agents and external engines require a restart.

### Publish a local web service

For an ngrok-style setup with your own relay, copy the [publishing examples](examples/publish/) outside the checkout. Replace the documentation addresses with the agent's allowed source and the web clients' allowed ranges. Set DNS for the public hostname to the relay and provide its certificate and private key. Use separate SSH host and agent keys. Copy only the agent public key to the relay. Obtain the host fingerprint independently with `ssh-keygen -lf host.pub -E sha256` and URL-encode its SHA256 value in the agent file.

1. On the relay, run `tunnelink serve --config relay.lenv`. This authorizes one SSH key and one loopback bind. It needs no upstream target.
2. On the machine running the web app, run `tunnelink reverse --config agent.lenv`. This makes an outbound SSH connection and forwards the relay's loopback port 9000 to local port 3000. A lost session retries every five seconds in this example. Initial authentication or bind failures exit with an error.
3. On the relay, run `tunnelink serve --config web.lenv` in a separate process. Connect to the configured HTTPS hostname on port 8443. Keep port 9000 private. Local users on the relay can reach that port directly, so use a dedicated trusted host.

For alternative agent routes use [paths.lenv](examples/publish/paths.lenv). Give each `via` row a final SSH hop with the relay username and verified pin. Earlier stream hops reach that relay. Each path must be authorized at its destination. Keep the same final relay to preserve the published address. If you choose different relays, arrange client routing separately.

Run `tunnelink test --config paths.lenv` to authenticate each path and check the local application or `probe` from the agent. This leaves the remote port untouched. Only `reverse` verifies bind permission and port availability. It starts authentication concurrently, requests one binding at a time and cancels other attempts on success. A disconnect triggers another selection after `interval`. The optional `TUNNELINK_DEBUG=1` trace reports route indexes, login or bind outcomes and listener errors such as `EADDRINUSE` without logging addresses or credentials.

Setting `hostname` switches an HTTP or HTTPS listener from CONNECT to a fixed web origin. The proxy checks the source CIDR and Host, forwards the request path, query and body, supports WebSocket upgrades and replaces client-supplied forwarding headers. Set `ca` for client certificates or add a username and password to the HTTPS listener URI for Basic authentication. Edge credentials are removed before forwarding. Cleartext web listeners reject certificate settings. Set `TUNNELINK_DEBUG=1` for refused status codes without request data. Use a private file. The target must be an HTTP(S) origin without a path. HTTPS upstreams use the runtime trust store. `timeout` limits upstream inactivity in milliseconds.

Alternatively, set an assigned domain and allowed networks in `ngrok.lenv`, then run `tunnelink export ngrok --config ngrok.lenv --output agent.yml` and `ngrok config check --config agent.yml`. The v3 export uses managed HTTPS, forwards to the fixed target and enforces source ranges. It disables the agent inspection UI and rejects local TLS files, listener credentials and chained paths. Supply agent authentication separately when starting ngrok. Exporting does not provision a domain or contact a provider.

### Share a web port

[sites.lenv](examples/publish/sites.lenv) maps two hostnames to different loopback apps. Repeat `site: HOST 'HTTP_OR_HTTPS_ORIGIN'` or `--site HOST,ORIGIN`. A `hostname` and `target` pair can supply the first site. All sites share the source policy and listener credentials. Use `client` rows to restrict certificates per site. Use separate listeners for independent trust roots. Unknown hosts receive 421. Run `tunnelink test --config sites.lenv` to send a HEAD request to the root of each origin.

- For native HTTPS, add `cert` and `key` covering all names. Run `tunnelink serve --config sites.lenv --watch`. A successful [reload](#reload-routes-and-access-rules) also disconnects WebSockets.
- For certificates managed by Caddy, keep local TLS files and credentials out of the config. Run `tunnelink export caddy-local --config sites.lenv --output Caddyfile` and `caddy validate --config Caddyfile`. Starting Caddy with this file uses its private CA and skips installing its root. Explicitly trust the root only in intended clients. The example binds to loopback. For public automatic HTTPS use `export caddy`, your own DNS names, an appropriate bind address, explicit client ranges and reachable certificate validation ports. The export disables redirects and the Caddy administration endpoint.
- For managed ngrok endpoints, use `export ngrok` with domains allocated to your account. The agent uses a separate public HTTPS URL per site. Configure allowed ranges for the actual public clients.

### Balance replicas of one site

Run `tunnelink serve --config examples/publish/replicas.lenv` with two local apps serving `HEAD /`. Use `curl -H 'Host: app.example.org' http://127.0.0.1:8080/` to exercise the pool. Put all replicas on one [site row](examples/publish/replicas.lenv) or use `--site HOST,ORIGIN,ORIGIN`. Keep one row per hostname.

With multiple origins the native listener checks each independently at startup and every `interval` milliseconds. A 2xx or 3xx reply before `timeout` makes a replica eligible. Traffic starts on the first successful result and rotates among healthy replicas. All-down pools return 503. A failed upstream request returns 502 if headers have not yet been sent. Tunnelink never retries the request automatically. A WebSocket stays on its selected origin. Inspection replay targets the original replica. Single-origin sites still receive no automatic probes. The `test` command reports every origin in row order.

Caddy exports use round-robin with active HEAD checks when all replicas of a site share a scheme. Caddy uses its own initial health state and success criteria. The ngrok export requires one origin per site.

### Inspect a development webhook

Run `tunnelink inspect --config web.lenv` with a native web configuration and authorized test data. Enter `list` for IDs, methods, status codes, body sizes and elapsed milliseconds. Enter `replay 1` to send request 1 to its original origin again. **Replaying can repeat side effects.** Use `clear` to discard the history and `quit` to stop. There is no network administration endpoint. The API equivalent is `serve(config, { inspect: true })` with `handle.inspector.history()`, `replay(id)` and `clear()`.

Ordinary serving records nothing. Inspection keeps at most 16 accepted requests including uploads in progress, with up to 64 KiB per body. Larger bodies still reach the app. Rejected requests and upgrades are excluded. The path, query and body can contain secrets and remain in process memory until eviction, clear, reload or shutdown. The summary hides those values. Replay sends the original method, request path, query and bytes, preserving only Host, Accept, Content-Type and Content-Encoding. Cookies, authorization and signature headers are omitted. Replay reports the response status and follows no redirects.

### Publish a UDP service

Use the same SSH relay and agent files without the web listener. Set `reverse: 'udp://127.0.0.1:9000'` on both ends and `target: 'udp://127.0.0.1:3000'` on the agent. Start the relay and agent as above. Send datagrams to port 9000 on the relay. The relay checks its source rules for the SSH client and each datagram sender. The agent checks the reported sender before contacting the target.

This extension requires Tunnelink at both ends. One SSH channel per source address and port carries datagrams prefixed by a two-byte network-order length. The relay accepts up to 128 simultaneous peers, queues up to eight packets during channel setup and drops packets under backpressure. Idle channels close after `timeout` milliseconds. SSH retransmission can delay later datagrams. Use direct UDP for latency-sensitive traffic.

### Docker image

Build from the checkout with `docker build -t tunnelink:local .`. Run `docker run --rm --network none tunnelink:local docs` for offline help. For a gateway on a private Docker network named `apps`, set `listen` to `tcp://0.0.0.0:8080`, `target` to the app's network name and port, and `allow` to the expected source CIDRs as seen inside the container. Mount the configuration read-only, readable by the image's `node` user.

```sh
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
  --network apps -p 127.0.0.1:8080:8080 \
  -v "$PWD/private.lenv:/run/private.lenv:ro" tunnelink:local \
  serve --config /run/private.lenv
```

The image contains the JavaScript CLI, production dependencies and offline rules. It omits Rust, VPN engines, systemd and the Docker daemon. Run the separate `container` command on a Docker host. Never mount the host Docker socket into a public gateway.

### VPN and migration

```sh
tunnelink migrate --config profile.yaml --output private.lenv
tunnelink export sing-box --config private.lenv --output client.json
tunnelink test --config private.lenv --engine sing-box
tunnelink run --config private.lenv --engine sing-box
```

Use a private file containing a VLESS URI, a JSON or YAML mapping, or Xray or sing-box JSON with VLESS, SOCKS5 or HTTP(S) hops or a sing-box WireGuard client endpoint. Avoid secrets in shell history. Migration extracts VLESS connection settings, WebSocket paths and host headers, the first DNS server and direct routing groups. Xray vnext users become separate candidates. Sing-box detours through SOCKS5, HTTP(S), SSH with one host key and VLESS stay in order. Xray `sockopt.dialerProxy` chains preserve VLESS and SOCKS5 or HTTP(S) hops, including proxy credentials and HTTPS server names. Both flat and nested server settings work. Xray proxy imports require a single server and at most one user.

A single sing-box URLTest pool must include every complete candidate once. Its order and health settings survive migration, as do explicit Xray observatory probe URLs and intervals. Review the probe URL before running and use an endpoint you control. The importer accepts intervals in milliseconds, seconds, minutes or hours up to one hour. An intermediate Xray hop must identify a unique user and server. A single Xray balancer and its observatory must select all complete paths and no intermediate hops. Missing or cyclic detours and qualified direct rules such as port-specific exceptions fail migration. A single Xray direct rule with both IP and domain conditions also fails migration. It requires both matches. Separate Tunnelink exceptions would let either match bypass the VPN. Review the saved links before use. Custom tool features such as arbitrary routing actions, custom balancing strategies and plugins are outside the importer. Exports to stdout are redacted links. An explicit `--output` creates a new private file. Protect it using OS file permissions, particularly on Windows.

Migration follows the tags assigned to plain sing-box `direct` and Xray `freedom` outbounds. It rejects conflicting uses of the `direct` tag and outbound settings it cannot preserve. A single IP becomes a host route. In Xray a bare domain rule matches a substring. Tunnelink records it as `keyword:TEXT`. A sing-box `domain` entry matches exactly. A leading dot on a suffix excludes the parent name in native and sing-box policy. Xray exports use a restricted expression to preserve that distinction. Migration recognizes only the generated expression form.

To migrate an external direct rule set, supply a trusted local copy explicitly with `tunnelink migrate --config profile.json --rule-set lan=lan.srs --output private.lenv`. Replace `lan` with the profile's tag. Repeat for each external tag. The importer reads JSON source regardless of extension. For compiled SRS it uses `sing-box rule-set decompile` and removes the private temporary directory. Only supply files you trust. No paths or URLs from the profile are opened. The API accepts a third argument to `readConfig`, a Map from tag to parsed JSON source. The resulting Links Notation contains the CIDRs and domains and can be used offline.

To use an existing WireGuard peer, set `engine: sing-box` and add a single hop such as the following in a private file. Replace the numeric peer address, tunnel address, allowed ranges and base64 keys with values from the operator. Percent-encode query values including `+`, `/`, `=` and commas. Use comma-separated prefixes for multiple addresses or ranges. Optional `psk` and `keepalive` supply a pre-shared key and interval in seconds.

```text
via: 'wireguard://192.0.2.1:51820?address=10.77.0.2%2F32&privateKey=PRIVATE&publicKey=PUBLIC&allowedIPs=0.0.0.0%2F0'
```

Each WireGuard row represents one userspace client peer. The generated policy rejects new inbound connections from that peer. The allowed ranges must cover the health probe, resolver and intended destinations. Use separate rows for alternatives. Key distribution and peer enrollment remain with the operator.

For a full tunnel choose `sing-box` 1.14, one or more `via` rows, an explicit HTTP health `probe` and optionally `dns` (default UDP 1.1.1.1 port 53). DNS goes through the pool. TUN enables automatic strict routing and DNS hijacking. `ipv6: true` adds IPv6. Add direct exceptions explicitly, for example `direct: 'geoip:private' 'geoip:ru'` and `domains: 'geosite:category-ru'`. [Offline rule data](src/rules/README.md) is bundled for these groups. Other policies accept CIDRs and domain suffixes. Xray provides an alternative loopback SOCKS listener with least-ping selection for VLESS, HTTP(S) and SOCKS5 paths, including ordered chains. Only complete paths participate in selection. Use an uncredentialed loopback listener for Xray. `run` preflights paths using temporary loopback inbounds, puts the first successful path first, stops remaining temporary probes and validates the tool configuration before launch. The engine receives configuration on stdin. Standalone exported configurations use the tool's own startup behavior.

Each temporary engine listener has up to `timeout` milliseconds to start. Tunnelink retries a refused loopback connection while waiting for the engine. A failed handshake or HTTP response fails that path immediately. Connection and response timeouts apply separately. Set `TUNNELINK_DEBUG=1` for the failure phase and elapsed time without addresses or credentials.

Xray accepts a numeric UDP DNS server with a separate port, or a TCP or HTTPS DNS URL. Use sing-box for DNS over TLS. Choose a DNS transport supported by the entire path. HTTP CONNECT carries TCP. For HTTPS proxy hops the Xray export enables system roots by default. An imported Xray proxy using bundled roots retains `useSystemCA=false` in its link. The native and sing-box clients refuse that Xray-specific setting. Test credentials, SNI and DNS with `node experiments/vpn-check.mjs` using sing-box 1.14.10, Xray 26.11.9 and OpenSSL on PATH.

`diagnose` reports local capabilities, port availability, route observations for numeric targets and DNS endpoints, resolver integration and service state. On Linux, repeat `--routeCheck INTERFACE,IP` to verify the kernel's selected interfaces. For example, `tunnelink diagnose --routeCheck lo,127.0.0.1 --routeCheck tunnelink,192.0.2.1` expects loopback and tunnel routes in that order. A private file uses one `routeCheck: tunnelink 192.0.2.1` row per check. This uses `ip route get` without sending traffic. Application-level exceptions inside a VPN engine are invisible to the kernel route lookup. A missing route, unavailable tool or mismatch exits nonzero and rolls back a new installation.

For an active DNS check use `diagnose --dnsCheck NAME --dnsExpected IP` with a record you control. The system resolver is the default. Add `--dnsResolver udp://IP:PORT` to check a particular DNS server. Only a match, mismatch or failure is reported. Mismatch or failure exits nonzero. When the check is configured during installation, either result rolls back the new unit and configuration. Unknown results need platform-specific verification. These observations cannot prove the absence of DNS leaks. On a dedicated systemd Linux host, install Node, the CLI at `/usr/local/bin/tunnelink` and sing-box in the system PATH. Review `tunnelink install` first. The explicit privileged command `sudo tunnelink install --config private.lenv --apply` writes a new system unit and private configuration, enables boot startup and checks for the interface. It changes system routing and may interrupt remote access. Use a local console. Stop it with `sudo systemctl disable --now tunnelink`.

To rehearse installation on Ubuntu arm64 without changing host routing, use the [isolated boot test](dev/log/issues/7/pulls/8/audit.md#isolated-boot-test). It checks HTTP traffic through TUN after installation, a second boot and a service restart.

### Other adapters and API

`export TOOL` also accepts `lenv`, `json`, `yaml`, `xml`, `ssh`, `nginx`, `traefik`, `iptables`, `docker`, `ngrok`, `caddy` and `caddy-local`. XML describes Tunnelink fields. The OpenSSH stanza uses known_hosts and maps one SSH hop to a TCP target. The nginx stream block and Traefik TCP dynamic config map fixed TCP targets. nginx also supports direct UDP. These are individual configuration fragments. Apply the remaining layers separately, including SSH on stream exports and TLS on OpenSSH exports. Stream exports reject HTTP logins, hostname routing and encrypted upstreams. Define Traefik's static `tunnelink` entry point separately. The firewall fragment targets one address family and port. Review placement with existing firewall rules before use. Docker output is an argument array. These exports do not install or activate rules.

```js
import { normalize, serve } from '@link-foundation/tunnelink';

const gateway = await serve(normalize({ target: 'tcp://127.0.0.1:3000' }));
// Call gateway.close() during shutdown.
```

To add a stream protocol, pass the same `{ adapters }` option to `serve(config, options)` and `testPaths(config, options)`. Use a Map from a new URI scheme to an async function accepting `(stream, hop, next)`. Negotiate the connection to the next endpoint and return a replacement duplex stream or leave the original open. Throw to mark the path unavailable. Connectors are trusted application code and stay out of saved files.

To select Rust, install the executable with `cargo install --locked --path rust -j 1` and use `serve --engine rust` with direct numeric TCP or UDP endpoints. JavaScript owns the CLI, persistence, VPN, encryption and protocol negotiation. The optional Rust engine owns fixed forwarding and CIDR filtering. It refuses nested routes and custom probes. See the [case study](dev/log/issues/7/pulls/8/README.md) for verification and limits.

## Contributing

See the [contribution guidelines](docs/CONTRIBUTING.md) and [development pipeline reference](docs/pipeline.md).

Quick steps:

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/my-feature`
3. Make your changes
4. Create a changeset: `bun run changeset`
5. Commit your changes (pre-commit hooks will run automatically)
6. Push and create a Pull Request

### Auto-regenerated preview screenshots

Pushes to main refresh the example app screenshots. Run `npm run example:web:preview-images` to [regenerate them locally](docs/pipeline.md#auto-regenerated-preview-screenshots).

## Best Practices

Tunnelink follows CI/CD best practices for AI-driven development. See [BEST-PRACTICES.md](docs/BEST-PRACTICES.md) for details on:

- File size limits for AI readability
- Automated formatting and linting
- Multi-runtime and cross-platform testing
- Changeset-based versioning
- Concurrency control for CI/CD pipelines

## License

[Unlicense](LICENSE) - Public Domain

Bundled data retains its [own notices](src/rules/README.md).
