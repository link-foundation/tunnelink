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

### Listeners and policy

- `tcp` and `udp` map the listener port to one target. UDP is direct. `tls` terminates TLS using `key` and `cert`. Add a `ca` to require client certificates. The same credential paths apply to outbound TLS. A fixed TCP or TLS listener can front a web application.
- `http` and `https` accept CONNECT. Listener user information enables Basic authentication. Use HTTPS for credentials. `socks5` accepts unauthenticated CONNECT. `vless` uses a UUID in the URI user field and TLS. Native VLESS supports TCP over ordinary TLS. Select a VPN engine for REALITY, Vision or WebSocket.
- `ssh` accepts public-key forwarding with server `key` and authorized `clientKey`. SSH clients verify the independently obtained SHA256 host key fingerprint in `pin`. Set `identity` for private-key login. `reverse` opens the configured remote TCP address on the first SSH hop and forwards connections to `target`. A Tunnelink SSH server must explicitly configure that same `reverse` address.
- `deny` takes precedence over `allow`. Default access is loopback only. Proxy destinations must match the configured `target` or a member of `destinations` by host and port. Use distinct listeners and policies at each trust boundary. Run multiple instances for separate traffic classes.
- For a Docker application set `image`, `containerPort`, a TCP target on 127.0.0.1 and a mutual TLS listener. `container --apply` runs Docker with dropped capabilities, publishing the application port on host loopback only. Trust the Docker host and its local users. This is not a sandbox for malicious images.

### VPN and migration

```sh
tunnelink migrate --config profile.yaml --output private.lenv
tunnelink export sing-box --config private.lenv --output client.json
tunnelink test --config private.lenv --engine sing-box
tunnelink run --config private.lenv --engine sing-box
```

Use a private file containing a VLESS URI, a JSON or YAML mapping, or Xray or sing-box JSON with VLESS outbounds. Avoid secrets in shell history. Migration extracts VLESS connection settings, the first DNS server and direct routing groups. Review the saved links before use. Custom tool features such as arbitrary routing actions, balancers, plugins, and multiple users per server are outside the importer. Exports to stdout are redacted links. An explicit `--output` creates a new private file. Protect it using OS file permissions, particularly on Windows.

For a full tunnel choose `sing-box` 1.14, one or more `via` rows, an explicit HTTP health `probe` and optionally `dns` (default UDP 1.1.1.1 port 53). DNS goes through the pool. TUN enables automatic strict routing and DNS hijacking. `ipv6: true` adds IPv6. Add direct exceptions explicitly, for example `direct: 'geoip:private' 'geoip:ru'` and `domains: 'geosite:category-ru'`. [Offline rule data](src/rules/README.md) is bundled for these groups. Other policies accept CIDRs and domain suffixes. Xray provides an alternative loopback SOCKS listener with least-ping selection for single-hop VLESS paths. `run` preflights paths using temporary loopback inbounds, orders successful candidates first and validates the tool configuration before launch. The engine receives configuration on stdin. Standalone exported configurations use the tool's own startup behavior.

`diagnose` reports local capabilities, port availability, route observations for numeric targets and DNS endpoints, resolver integration and service state. For an active check use `diagnose --dnsCheck NAME --dnsExpected IP` with a record you control. The system resolver is the default. Add `--dnsResolver udp://IP:PORT` to check a particular DNS server. Only a match, mismatch or failure is reported. Unknown results need platform-specific verification. These observations cannot prove the absence of DNS leaks. On a dedicated systemd Linux host, install Node, the CLI at `/usr/local/bin/tunnelink` and sing-box in the system PATH. Review `tunnelink install` first. The explicit privileged command `sudo tunnelink install --config private.lenv --apply` writes a new system unit and private configuration, enables boot startup and checks for the interface. It changes system routing and may interrupt remote access. Use a local console. Stop it with `sudo systemctl disable --now tunnelink`.

### Other adapters and API

`export TOOL` also accepts `lenv`, `json`, `yaml`, `xml`, `ssh`, `nginx`, `traefik`, `iptables` and `docker`. XML describes Tunnelink fields. The OpenSSH stanza uses known_hosts. The nginx stream block and Traefik TCP dynamic config map fixed targets. Define Traefik's static `tunnelink` entry point separately. The firewall fragment targets one address family and port. Review placement with existing firewall rules before use. Docker output is an argument array. These exports do not install or activate rules.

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
