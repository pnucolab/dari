#!/bin/bash
# Build the dari-compute-node deb package (needs dpkg-deb). The LDAP CA is no longer bundled:
# the node pins the CA announced by the DARI API on first configuration.
set -euo pipefail

cd "$(dirname "$0")"
version=$(sed -n 's/^Version: //p' pkg/DEBIAN/control)
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

cp -a pkg "$stage/pkg"
find "$stage/pkg" -type d -exec chmod 755 {} +
find "$stage/pkg" -type f -exec chmod 644 {} +
chmod 755 "$stage"/pkg/DEBIAN/{config,preinst,postinst,prerm,postrm} \
    "$stage/pkg/usr/bin/dari-compute-setup" "$stage/pkg/usr/lib/dari/compute/node-sync"

dpkg-deb --root-owner-group --build "$stage/pkg" "dari-compute-node_${version}_all.deb"
echo "Built: dari-compute-node_${version}_all.deb"
