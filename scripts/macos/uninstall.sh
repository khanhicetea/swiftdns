#!/bin/bash
# Restore the previous DNS servers and remove swiftdns. If dnscrypt-proxy is
# installed and was the resolver on 127.0.0.1, it takes over again. The config
# directory is left in place.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo"; exit 1; }
source "$(dirname "$0")/common.sh"

echo "==> Restoring DNS servers"
restore_dns

launchctl bootout system "$PLIST" 2>/dev/null || true
rm -f "$PLIST" "$BIN"

# No backup for these: they used 127.0.0.1 before swiftdns was installed.
left=$(services_on_localhost)
if [[ -n "$left" ]] && has_dnscrypt; then
  "$BREW_PREFIX/bin/brew" services start dnscrypt-proxy
  sleep 3
  echo "dnscrypt-proxy is serving 127.0.0.1:53 again"
elif [[ -n "$left" ]]; then
  # Nothing listens on 127.0.0.1 any more; without this DNS would be dead.
  while IFS= read -r svc; do
    networksetup -setdnsservers "$svc" Empty
    echo "    $svc: back to DHCP DNS"
  done <<< "$left"
fi
dscacheutil -flushcache; killall -HUP mDNSResponder || true
echo "swiftdns removed (config kept in $ETC)"
