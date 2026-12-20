# Offline direct-route groups

These files contain static routing data for the example requested in issue 7.
Tunnelink uses them only for an explicitly selected group. No host lookup is involved.

- `ru.json.gz` contains [ipverse RIR allocations](https://github.com/ipverse/rir-ip/blob/b148c5c930ffc203cb818fa4b53fd2816c8a5778/country/ru/aggregated.json) under CC0. Allocation is an approximation for routing.
- `category-ru.json.gz` contains the [domain-list-community](https://github.com/v2fly/domain-list-community) category (MIT, see LICENSE) from the [sing-geosite data build](https://github.com/SagerNet/sing-geosite/blob/1e58418ab65aaa03fa0604ec7b31533db79bc6d2/geosite-category-ru.srs), converted with `sing-box rule-set decompile` 1.14.10.

Both are JSON source compressed with `gzip -n`. The adapter embeds rules inline. Rebuild and review these snapshots when changing the routing policy.
