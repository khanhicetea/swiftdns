#!/bin/bash
# Install swiftdns as the system resolver on 127.0.0.1:53, replacing dnscrypt-proxy.
# Usage: make build && sudo ./scripts/macos/install.sh   (or from a release archive)
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo"; exit 1; }
cd "$(dirname "$0")/../.."

BIN=/usr/local/bin/swiftdns
ETC=/opt/homebrew/etc/swiftdns
PLIST=/Library/LaunchDaemons/local.swiftdns.plist
LOG=/var/log/swiftdns.log
OWNER="${SUDO_USER:-root}"

ARCH=$(uname -m); [[ $ARCH == x86_64 ]] && ARCH=amd64
SRC=""
# Newest runnable candidate wins, so a fresh `make build` beats an old `make dist`.
for f in "bin/swiftdns-darwin-$ARCH" bin/swiftdns; do
  if [[ -x "$f" ]] && "$f" -version >/dev/null 2>&1; then
    [[ -z "$SRC" || "$f" -nt "$SRC" ]] && SRC="$f"
  fi
done
[[ -n "$SRC" ]] || { echo "no runnable macOS binary in bin/ - run: make build"; exit 1; }

echo "==> Installing $BIN from $SRC ($("$SRC" -version))"
install -d -m 755 /usr/local/bin
install -m 755 -o root -g wheel "$SRC" "$BIN"

echo "==> Config in $ETC (existing files are kept)"
install -d -m 755 -o "$OWNER" "$ETC"
for f in swiftdns.json cloaking-rules.txt forwarding-rules.txt; do
  [[ -e "$ETC/$f" ]] || install -m 644 -o "$OWNER" "etc/$f" "$ETC/$f"
done
"$BIN" -config "$ETC/swiftdns.json" -check

cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>local.swiftdns</string>
  <key>ProgramArguments</key>
  <array><string>$BIN</string><string>-config</string><string>$ETC/swiftdns.json</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>$LOG</string>
  <key>StandardErrorPath</key><string>$LOG</string>
</dict>
</plist>
EOF
chmod 644 "$PLIST"; chown root:wheel "$PLIST"

echo "==> Stopping dnscrypt-proxy (frees port 53)"
/opt/homebrew/bin/brew services stop dnscrypt-proxy || true
launchctl bootout system/local.cfdns 2>/dev/null || true

echo "==> Starting swiftdns"
launchctl bootout system "$PLIST" 2>/dev/null || true
launchctl bootstrap system "$PLIST"

ok=""
for _ in $(seq 1 15); do
  [[ -n "$(dig @127.0.0.1 +short +time=1 +tries=1 example.com 2>/dev/null)" ]] && { ok=1; break; }
  sleep 1
done
dscacheutil -flushcache; killall -HUP mDNSResponder || true

if [[ -z "$ok" ]]; then
  echo "!! swiftdns is not answering. Last log lines:"; tail -20 "$LOG"
  echo "!! Roll back with: sudo ./scripts/macos/uninstall.sh"; exit 1
fi
echo "example.com -> $(dig @127.0.0.1 +short example.com A | tr '\n' ' ')"
echo "google.com  -> $(dig @127.0.0.1 +short google.com A | head -2 | tr '\n' ' ')"
echo "Done. Log: $LOG | clear cache: swiftdns flush [domain] | stats: sudo killall -USR2 swiftdns | re-probe CF: sudo killall -USR1 swiftdns"
