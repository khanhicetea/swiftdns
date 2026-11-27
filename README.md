# swiftdns

A fast local DNS resolver for macOS, written in Go. It replaces `dnscrypt-proxy`:

- **DNS-over-HTTPS** to a pool of upstreams (Quad9 and Cloudflare by default). Reaches them through bootstrap IPs, so it never needs plain DNS. Prefers the fastest upstream (EWMA latency) and fails over automatically.
- **Cache** with LRU eviction, TTL clamping and negative caching (RFC 2308). Identical concurrent queries are coalesced into one upstream request.
- **Cloudflare best-edge rewrite.** Any answer pointing into Cloudflare's network is rewritten to the Cloudflare edge IP that is currently fastest from this machine. It re-probes every 15 minutes and only switches when the new IP is at least 15% faster. This works around ISPs that drop packets to Cloudflare's default ranges.
- **Local rules**: cloaking and forwarding files in dnscrypt-proxy syntax, hot-reloaded when they change. `localhost` resolves locally; single-label names and private-use zones (`.lan`, `.local`, `.home.arpa`, private reverse zones) never leave the machine.

```
apps ─► 127.0.0.1:53 swiftdns ─► cloak / forward rules
                              ─► cache
                              ─► DoH pool (quad9, cloudflare)
                              ─► Cloudflare best-IP rewrite (at serve time)
```

## Build and run

```bash
make build                                 # bin/swiftdns
make test                                  # go test -race ./...
./bin/swiftdns -config etc/dev.json        # dev instance on 127.0.0.1:5399, logs every query
./bin/swiftdns -config etc/dev.json -probe-only   # rank Cloudflare edge IPs and exit
```

## Install as the system resolver

```bash
make build && sudo ./scripts/install.sh    # stops dnscrypt-proxy, starts swiftdns on 127.0.0.1:53
sudo ./scripts/uninstall.sh                # back to dnscrypt-proxy
```

- Config: `/opt/homebrew/etc/swiftdns/swiftdns.json` (see `etc/swiftdns.json`). Rule files live next to it and reload automatically.
- Log: `/var/log/swiftdns.log`

| Signal | Effect |
|---|---|
| `sudo killall -USR1 swiftdns` | re-probe Cloudflare edge IPs now |
| `sudo killall -USR2 swiftdns` | log stats (queries, cache hits, per-upstream latency) |
| `sudo killall -HUP swiftdns` | reload rule files |

## Layout

| Path | What |
|---|---|
| `cmd/swiftdns` | main: config, wiring, signals |
| `internal/server` | request pipeline, singleflight |
| `internal/upstream` | DoH client (RFC 8484, HTTP/2), plain DNS, latency-aware pool |
| `internal/cache` | TTL + LRU cache |
| `internal/cfrewrite` | Cloudflare ranges, answer rewrite, edge-IP prober |
| `internal/rules` | cloaking and forwarding rules, file watcher |
| `internal/config` | JSON config (`encoding/json/v2`) |
