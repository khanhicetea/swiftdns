#!/bin/bash
# Remove swiftdns and give port 53 back to dnscrypt-proxy. Config in
# /opt/homebrew/etc/swiftdns is left in place.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo"; exit 1; }

PLIST=/Library/LaunchDaemons/local.swiftdns.plist
launchctl bootout system "$PLIST" 2>/dev/null || true
rm -f "$PLIST" /usr/local/bin/swiftdns

/opt/homebrew/bin/brew services start dnscrypt-proxy
sleep 3
dscacheutil -flushcache; killall -HUP mDNSResponder || true
echo "example.com -> $(dig @127.0.0.1 +short example.com A | tr '\n' ' ')"
echo "swiftdns removed; dnscrypt-proxy is serving 127.0.0.1:53 again"
