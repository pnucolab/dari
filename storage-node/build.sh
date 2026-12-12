#!/bin/bash
# Build the dari-storage-node deb package (needs dpkg-deb). The shared helpers (common.sh) live in
# the compute-node package tree and are copied in at build time.
set -euo pipefail

cd "$(dirname "$0")"
version=$(sed -n 's/^Version: //p' pkg/DEBIAN/control)
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

cp -a pkg "$stage/pkg"
cp ../compute-node/pkg/usr/lib/dari/compute/common.sh "$stage/pkg/usr/lib/dari/storage/common.sh"
find "$stage/pkg" -type d -exec chmod 755 {} +
find "$stage/pkg" -type f -exec chmod 644 {} +
chmod 755 "$stage"/pkg/DEBIAN/{config,preinst,postinst,prerm,postrm} \
    "$stage/pkg/usr/bin/dari-storage-setup" "$stage/pkg/usr/lib/dari/storage/node-sync"

dpkg-deb --root-owner-group --build "$stage/pkg" "dari-storage-node_${version}_all.deb"
echo "Built: dari-storage-node_${version}_all.deb"
