# swiftdns

[![CI](https://github.com/khanhicetea/swiftdns/actions/workflows/ci.yml/badge.svg)](https://github.com/khanhicetea/swiftdns/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/khanhicetea/swiftdns)](https://github.com/khanhicetea/swiftdns/releases/latest)

A fast local DNS resolver for macOS, written in Go. It replaces `dnscrypt-proxy`:

- **DNS-over-HTTPS** to a pool of upstreams (Quad9 and Cloudflare by default). Reaches them through bootstrap IPs, so it never needs plain DNS. Prefers the fastest upstream (EWMA latency) and fails over automatically.
- **Cache** with LRU eviction, TTL clamping and negative caching (RFC 2308). Recently expired addresses are served at once and refreshed in the background; when every upstream fails, answers up to a day old keep working (RFC 8767). Identical concurrent queries are coalesced into one upstream request.
- **Cloudflare best-edge rewrite.** Any answer pointing into Cloudflare's network is rewritten to the Cloudflare edge IP that is currently fastest from this machine. It re-probes every 15 minutes and only switches when the new IP is at least 10% faster. This works around ISPs that drop packets to Cloudflare's default ranges. Services tied to their own IPs (Spectrum such as `gitlab.com` SSH, tunnels, Email Routing, NTP) are left untouched.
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

Prebuilt archives for macOS, Linux and Windows (amd64 and arm64) are on the
[releases page](https://github.com/khanhicetea/swiftdns/releases/latest). Each
archive contains the binary, example config and the install scripts for its OS;
unpack it and run the install command below from inside the folder.
Releases are built by CI whenever a `v*` tag is pushed.

`make dist` cross-compiles every platform into `bin/swiftdns-<os>-<arch>[.exe]`.

| | macOS | Linux (systemd) | Windows 10/11 |
|---|---|---|---|
| Install | `make build && sudo ./scripts/macos/install.sh` | `make dist && sudo ./scripts/linux/install.sh` | elevated PowerShell: `.\scripts\windows\install.ps1` |
| Uninstall | `sudo ./scripts/macos/uninstall.sh` | `sudo ./scripts/linux/uninstall.sh` | `.\scripts\windows\uninstall.ps1` |
| Runs as | LaunchDaemon `local.swiftdns` | systemd `swiftdns.service` (dynamic user + `CAP_NET_BIND_SERVICE`) | Windows service `swiftdns` (auto-restart on failure) |
| Config | `/opt/homebrew/etc/swiftdns/` (Intel: `/usr/local/etc/swiftdns/`) | `/etc/swiftdns/` | `%ProgramData%\swiftdns\` |
| Logs | `/var/log/swiftdns.log` | `journalctl -u swiftdns` | `%ProgramData%\swiftdns\swiftdns.log` |
| System DNS | every non-VPN network service → `127.0.0.1` (replaces dnscrypt-proxy if installed) | systemd-resolved → 127.0.0.1 (`DNSSEC=no`, NetworkManager global DNS), or `/etc/resolv.conf` | every active non-VPN adapter → `127.0.0.1`, `::1` |

Rule files live next to the config and reload automatically on every platform.
Uninstall restores the previous DNS settings first, then removes the service.

### Clear the cache

```bash
swiftdns flush               # everything
swiftdns flush example.com   # example.com and its subdomains
```

Works on every platform and needs no `sudo`: it asks the running daemon, which
also flushes the operating system's DNS cache (always in full). Only this
machine can flush. On Windows the binary is not on `PATH`; run
`& "$env:ProgramFiles\swiftdns\swiftdns.exe" flush`. Browsers keep their own short-lived DNS cache.

### Stats

```bash
swiftdns stats               # queries, cache hits, upstream latency, best edge IPs
```

Like `flush`, it works on every platform without `sudo`, from this machine only.

### Stale answers

In the `cache` section of the config:

| Key | Default | Effect |
|---|---|---|
| `serve_stale` | `1h` | an A/AAAA/HTTPS answer that expired less than this ago is returned at once with a 30 s TTL and refreshed in the background |
| `serve_stale_on_error` | `24h` | any answer that expired less than this ago is returned when the upstreams fail or take over 1.8 s |

Set either to `0s` to turn it off. After a site moves, the first lookup can
still return the old address; `swiftdns flush example.com` drops it.

### Signals

On macOS and Linux, signals control the running daemon (Windows has none; stats are logged hourly everywhere):

| Signal | Effect |
|---|---|
| `USR1` | re-probe Cloudflare edge IPs now |
| `USR2` | log stats (queries, cache hits, per-upstream latency) |
| `HUP` | reload rule files |

macOS: `sudo killall -USR2 swiftdns` · Linux: `sudo systemctl kill -s USR2 swiftdns`, `sudo systemctl reload swiftdns`

Why `DNSSEC=no` on Linux: swiftdns rewrites Cloudflare answers and strips their
signatures, so a validating stub would reject them. The DoH upstreams (Quad9,
Cloudflare) still validate DNSSEC.

## Layout

| Path | What |
|---|---|
| `cmd/swiftdns` | main: config, wiring, signals; `platform_*.go` for OS specifics and the Windows service |
| `internal/server` | request pipeline, singleflight |
| `internal/upstream` | DoH client (RFC 8484, HTTP/2), plain DNS, latency-aware pool |
| `internal/cache` | TTL + LRU cache |
| `internal/cfrewrite` | Cloudflare ranges, answer rewrite, edge-IP prober |
| `internal/rules` | cloaking and forwarding rules, file watcher |
| `internal/config` | JSON config (`encoding/json/v2`) |
