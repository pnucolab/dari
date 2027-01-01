#!/bin/bash
# Build the transitional dari-storage-node package (storage nodes are served by dari-client).
set -euo pipefail

cd "$(dirname "$0")"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

cp -a pkg "$stage/pkg"
install -D -m 644 README.md "$stage/pkg/usr/share/doc/dari-storage-node/README.md"
version=$(sed -n 's/^Version: //p' "$stage/pkg/DEBIAN/control")
find "$stage/pkg" -type d -exec chmod 755 {} +
find "$stage/pkg" -type f -exec chmod 644 {} +
chmod 755 "$stage"/pkg/DEBIAN/{postinst,postrm}
dpkg-deb --root-owner-group --build "$stage/pkg" "dari-storage-node_${version}_all.deb"
# same name across releases (the download link stays dari-storage-node_amd64.deb)
cp "dari-storage-node_${version}_all.deb" "dari-storage-node_${version}_amd64.deb"
echo "Built: dari-storage-node_${version}_all.deb"
