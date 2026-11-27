#!/bin/bash
# Remove swiftdns and restore the previous system DNS setup. /etc/swiftdns is kept.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo"; exit 1; }

RESOLVED_DROPIN=/etc/systemd/resolved.conf.d/swiftdns.conf
NM_DROPIN=/etc/NetworkManager/conf.d/90-swiftdns.conf
RESOLV_BACKUP=/etc/swiftdns/resolv.conf.backup

# Restore DNS first, so the machine never points at a resolver that is gone.
if [[ -e "$RESOLV_BACKUP.symlink" ]]; then
  rm -f /etc/resolv.conf
  ln -s "$(cat "$RESOLV_BACKUP.symlink")" /etc/resolv.conf
  rm -f "$RESOLV_BACKUP.symlink"
elif [[ -e "$RESOLV_BACKUP" ]]; then
  rm -f /etc/resolv.conf
  mv "$RESOLV_BACKUP" /etc/resolv.conf
fi
rm -f "$RESOLVED_DROPIN"
if [[ -e "$NM_DROPIN" ]]; then
  rm -f "$NM_DROPIN"
  systemctl reload NetworkManager 2>/dev/null || systemctl restart NetworkManager 2>/dev/null || true
fi
if systemctl is-active -q systemd-resolved; then
  systemctl restart systemd-resolved
  resolvectl flush-caches 2>/dev/null || true
fi

systemctl disable --now swiftdns 2>/dev/null || true
rm -f /etc/systemd/system/swiftdns.service /usr/local/bin/swiftdns
systemctl daemon-reload

getent ahostsv4 example.com | head -1 || true
echo "swiftdns removed; previous DNS settings restored (config kept in /etc/swiftdns)"
