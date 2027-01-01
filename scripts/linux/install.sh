#!/bin/bash
# Install swiftdns as the system resolver on Linux (systemd).
#
#   make dist               # or `make build` on the Linux box itself
#   sudo ./scripts/linux/install.sh
#
# DNS wiring:
#   - systemd-resolved running: resolved forwards everything to 127.0.0.1
#     (drop-in in /etc/systemd/resolved.conf.d). With NetworkManager, a
#     global-DNS drop-in stops per-connection DHCP DNS from leaking queries.
#   - otherwise: /etc/resolv.conf -> "nameserver 127.0.0.1" (old file backed up).
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo"; exit 1; }
cd "$(dirname "$0")/../.."

BIN=/usr/local/bin/swiftdns
ETC=/etc/swiftdns
UNIT=/etc/systemd/system/swiftdns.service
STATE=/var/lib/swiftdns
RESOLVED_DROPIN=/etc/systemd/resolved.conf.d/swiftdns.conf
NM_DROPIN=/etc/NetworkManager/conf.d/90-swiftdns.conf
RESOLV_BACKUP=/etc/swiftdns/resolv.conf.backup

case "$(uname -m)" in
  x86_64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) echo "unsupported arch $(uname -m)"; exit 1 ;;
esac
SRC=""
# Newest runnable candidate wins, so a fresh `make build` beats an old `make dist`.
for f in "bin/swiftdns-linux-$ARCH" bin/swiftdns; do
  if [[ -x "$f" ]] && "$f" -version >/dev/null 2>&1; then
    [[ -z "$SRC" || "$f" -nt "$SRC" ]] && SRC="$f"
  fi
done
[[ -n "$SRC" ]] || { echo "no runnable Linux binary in bin/ - run: make dist"; exit 1; }
command -v systemctl >/dev/null || { echo "systemd is required"; exit 1; }

echo "==> Checking port 53 on 127.0.0.1"
if ss -Hlnu 2>/dev/null | awk '{print $4}' | grep -Eq '^(127\.0\.0\.1|0\.0\.0\.0|\*|\[::\]):53$'; then
  if ! systemctl is-active -q swiftdns; then
    echo "!! port 53 is already in use:"; ss -lnup 'sport = :53'
    echo "!! stop that service first (dnsmasq, bind9, dnscrypt-proxy...)"; exit 1
  fi
fi

echo "==> Installing $BIN from $SRC ($("$SRC" -version))"
install -m 755 "$SRC" "$BIN"

echo "==> Config in $ETC (existing files are kept)"
install -d -m 755 "$ETC"
for f in swiftdns.json cloaking-rules.txt forwarding-rules.txt; do
  [[ -e "$ETC/$f" ]] || install -m 644 "etc/$f" "$ETC/$f"
done
# The service runs as an unprivileged dynamic user that can only write $STATE.
sed -i -E 's#"state_file": "((cf|cloudfront|bunny)-best-ip)"#"state_file": "/var/lib/swiftdns/\1"#' "$ETC/swiftdns.json"
"$BIN" -config "$ETC/swiftdns.json" -check

echo "==> Writing $UNIT"
cat > "$UNIT" <<EOF
[Unit]
Description=swiftdns local DNS-over-HTTPS resolver
Documentation=https://github.com/khanhicetea/swiftdns
After=network-online.target
Wants=network-online.target nss-lookup.target
Before=nss-lookup.target

[Service]
ExecStart=$BIN -config $ETC/swiftdns.json
ExecReload=/bin/kill -HUP \$MAINPID
Restart=always
RestartSec=2
DynamicUser=yes
StateDirectory=swiftdns
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
LockPersonality=yes
MemoryDenyWriteExecute=yes

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable swiftdns >/dev/null
systemctl restart swiftdns

ok=""
for _ in $(seq 1 15); do
  if command -v dig >/dev/null; then
    [[ -n "$(dig @127.0.0.1 +short +time=1 +tries=1 example.com 2>/dev/null)" ]] && { ok=1; break; }
  elif systemctl is-active -q swiftdns && ss -Hlnu 'sport = :53' | grep -q 127.0.0.1; then
    ok=1; break
  fi
  sleep 1
done
if [[ -z "$ok" ]]; then
  echo "!! swiftdns is not answering:"; journalctl -u swiftdns -n 20 --no-pager
  echo "!! system DNS was NOT changed. Remove with: sudo ./scripts/linux/uninstall.sh"; exit 1
fi

echo "==> Pointing system DNS at 127.0.0.1"
if systemctl is-active -q systemd-resolved; then
  install -d -m 755 "$(dirname "$RESOLVED_DROPIN")"
  cat > "$RESOLVED_DROPIN" <<'EOF'
# Added by swiftdns: send every query to swiftdns on 127.0.0.1.
# DNSSEC=no because swiftdns rewrites Cloudflare answers (signatures are
# stripped); swiftdns' DoH upstreams validate DNSSEC themselves.
[Resolve]
DNS=127.0.0.1
Domains=~.
DNSSEC=no
DNSOverTLS=no
EOF
  if systemctl is-active -q NetworkManager; then
    cat > "$NM_DROPIN" <<'EOF'
# Added by swiftdns: use swiftdns for every connection instead of DHCP DNS.
[global-dns-domain-*]
servers=127.0.0.1
EOF
    systemctl reload NetworkManager || systemctl restart NetworkManager
  fi
  systemctl restart systemd-resolved
  resolvectl flush-caches 2>/dev/null || true
  MODE="systemd-resolved"
else
  if [[ ! -e "$RESOLV_BACKUP" && ! -e "$RESOLV_BACKUP.symlink" ]]; then
    if [[ -L /etc/resolv.conf ]]; then
      readlink /etc/resolv.conf > "$RESOLV_BACKUP.symlink"
    else
      cp /etc/resolv.conf "$RESOLV_BACKUP"
    fi
  fi
  rm -f /etc/resolv.conf
  printf '# Managed by swiftdns (backup: %s)\nnameserver 127.0.0.1\noptions edns0 trust-ad\n' "$RESOLV_BACKUP" > /etc/resolv.conf
  if systemctl is-active -q NetworkManager; then
    printf '# Added by swiftdns: keep NetworkManager away from /etc/resolv.conf\n[main]\ndns=none\n' > "$NM_DROPIN"
    systemctl reload NetworkManager || true
  fi
  MODE="/etc/resolv.conf"
fi

echo "==> Check ($MODE)"
getent ahostsv4 example.com | head -1 || true
getent ahostsv4 google.com | head -1 || true
echo "Done. Logs: journalctl -u swiftdns -f | stats: sudo systemctl kill -s USR2 swiftdns"
echo "Clear cache: swiftdns flush [domain]"
echo "Reload rules: sudo systemctl reload swiftdns | re-probe CF: sudo systemctl kill -s USR1 swiftdns"
