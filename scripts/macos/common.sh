# Shared by install.sh and uninstall.sh (sourced, not run).

# hw.optional.arm64 is right even in an x86_64 (Rosetta) shell; uname -m is not.
if [[ "$(sysctl -n hw.optional.arm64 2>/dev/null)" == 1 ]]; then
  ARCH=arm64; BREW_PREFIX=/opt/homebrew
else
  ARCH=amd64; BREW_PREFIX=/usr/local
fi
BIN=/usr/local/bin/swiftdns
ETC=$BREW_PREFIX/etc/swiftdns   # same as defaultConfigPath in platform_unix.go
PLIST=/Library/LaunchDaemons/local.swiftdns.plist
LOG=/var/log/swiftdns.log
DNS_BACKUP=$ETC/dns-backup.txt  # lines of "<service><TAB><servers or Empty>"

has_dnscrypt() { [[ -e "$BREW_PREFIX/opt/dnscrypt-proxy" ]]; }

# Enabled network services backed by a real device (VPNs have none).
network_services() {
  networksetup -listnetworkserviceorder | awk '
    /^\([0-9]+\) / { name = $0; sub(/^\([0-9]+\) /, "", name); next }
    /^\(\*\) /     { name = ""; next }
    /^\(Hardware Port: / { if (name != "" && $0 !~ /Device: *\)$/) print name; name = "" }'
}

# Static DNS servers of a service, space separated; "Empty" (what
# -setdnsservers takes to mean DHCP) when there are none.
get_dns() {
  local s
  s=$(networksetup -getdnsservers "$1" | grep -E '^[0-9a-fA-F:.]+$' | tr '\n' ' ') || true
  s=${s% }
  echo "${s:-Empty}"
}

# Point every service at swiftdns, remembering what it used before.
use_swiftdns_dns() {
  local svc old
  while IFS= read -r svc; do
    old=$(get_dns "$svc")
    [[ "$old" == 127.0.0.1 ]] && continue
    if ! cut -f1 "$DNS_BACKUP" 2>/dev/null | grep -Fxq -- "$svc"; then
      printf '%s\t%s\n' "$svc" "$old" >> "$DNS_BACKUP"
    fi
    networksetup -setdnsservers "$svc" 127.0.0.1
    echo "    $svc: 127.0.0.1 (was: $old)"
  done < <(network_services)
}

# Undo use_swiftdns_dns. Services changed by someone else since are left alone.
restore_dns() {
  local svc old
  [[ -f "$DNS_BACKUP" ]] || return 0
  while IFS=$'\t' read -r svc old; do
    [[ "$(get_dns "$svc")" == 127.0.0.1 ]] || continue
    # shellcheck disable=SC2086  # $old is a list of servers
    networksetup -setdnsservers "$svc" $old || continue
    echo "    $svc: restored $old"
  done < "$DNS_BACKUP"
  rm -f "$DNS_BACKUP"
}

# Services that still use 127.0.0.1.
services_on_localhost() {
  local svc
  while IFS= read -r svc; do
    [[ "$(get_dns "$svc")" == 127.0.0.1 ]] && echo "$svc"
  done < <(network_services)
  return 0
}
