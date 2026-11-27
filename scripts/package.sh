#!/bin/bash
# Package the binaries from `make dist` into release archives:
#   dist/swiftdns-<version>-<os>-<arch>.tar.gz   (macOS, Linux)
#   dist/swiftdns-<version>-windows-<arch>.zip
#   dist/checksums.txt
# Each archive has the same layout as the repo, so the install scripts run
# straight from the unpacked folder.
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="${1:?usage: scripts/package.sh <version>}"
rm -rf dist && mkdir -p dist

for bin in bin/swiftdns-*-*; do
  name=$(basename "$bin" .exe)          # swiftdns-linux-amd64
  os_arch=${name#swiftdns-}             # linux-amd64
  os=${os_arch%-*}
  pkg="swiftdns-$VERSION-$os_arch"
  root="dist/$pkg"

  mkdir -p "$root/bin" "$root/etc" "$root/scripts"
  cp "$bin" "$root/bin/"
  cp etc/swiftdns.json etc/cloaking-rules.txt etc/forwarding-rules.txt "$root/etc/"
  case $os in
    darwin)  cp -R scripts/macos "$root/scripts/" ;;
    linux)   cp -R scripts/linux "$root/scripts/" ;;
    windows) cp -R scripts/windows "$root/scripts/" ;;
  esac
  cp README.md "$root/"
  [[ -f LICENSE ]] && cp LICENSE "$root/"

  if [[ $os == windows ]]; then
    (cd dist && zip -qr "$pkg.zip" "$pkg")
  else
    tar -C dist -czf "dist/$pkg.tar.gz" "$pkg"
  fi
  rm -rf "$root"
  echo "  dist/$pkg"
done

cd dist
if command -v sha256sum >/dev/null; then
  sha256sum swiftdns-* > checksums.txt
else
  shasum -a 256 swiftdns-* > checksums.txt
fi
cat checksums.txt
