#!/bin/bash
# Build the dari-storage-node deb package (needs dpkg-deb and docker for the static dari-node
# binary; set DARI_NODE_BIN=/path/to/dari-node to use a prebuilt one). The shared helpers
# (common.sh) and the binary build live in the client tree.
set -euo pipefail

cd "$(dirname "$0")"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

cp -a pkg "$stage/pkg"
cp ../client/pkg/usr/lib/dari/client/common.sh "$stage/pkg/usr/lib/dari/storage/common.sh"
install -D -m 755 ../client/pkg/usr/lib/dari/login-event "$stage/pkg/usr/lib/dari/login-event"
install -D -m 644 ../client/pkg/usr/share/pam-configs/dari-login "$stage/pkg/usr/share/pam-configs/dari-login"
../client/build-dari-node.sh "$stage/bin"
install -D -m 755 "$stage/bin/dari-node" "$stage/pkg/usr/lib/dari/dari-node"
install -D -m 644 README.md "$stage/pkg/usr/share/doc/dari-storage-node/README.md"

case "$(file -b "$stage/pkg/usr/lib/dari/dari-node")" in
    *x86-64*) arch=amd64 ;;
    *aarch64*) arch=arm64 ;;
    *) echo "unknown architecture of dari-node" >&2; exit 1 ;;
esac
sed -i "s/^Architecture: .*/Architecture: $arch/" "$stage/pkg/DEBIAN/control"
# resource reports: all-smi and the 10-second pusher, as in dari-client
../client/fetch-all-smi.sh "$arch" "$stage/pkg/usr/lib/dari/all-smi" "$stage/pkg/usr/share/doc/dari-storage-node/all-smi.LICENSE"
install -m 755 ../client/pkg/usr/lib/dari/client/stats-push "$stage/pkg/usr/lib/dari/storage/stats-push"
install -m 644 ../client/pkg/usr/lib/systemd/system/dari-allsmi.service "$stage/pkg/usr/lib/systemd/system/dari-allsmi.service"
sed 's#/usr/lib/dari/client/stats-push#/usr/lib/dari/storage/stats-push#' ../client/pkg/usr/lib/systemd/system/dari-stats.service \
    > "$stage/pkg/usr/lib/systemd/system/dari-stats.service"
version=$(sed -n 's/^Version: //p' "$stage/pkg/DEBIAN/control")

find "$stage/pkg" -type d -exec chmod 755 {} +
find "$stage/pkg" -type f -exec chmod 644 {} +
chmod 755 "$stage"/pkg/DEBIAN/{config,preinst,postinst,prerm,postrm} "$stage/pkg/usr/lib/dari/dari-node" "$stage/pkg/usr/lib/dari/all-smi" \
    "$stage/pkg/usr/lib/dari/storage/stats-push" "$stage/pkg/usr/bin/dari-storage-setup" "$stage/pkg/usr/lib/dari/storage/node-sync" "$stage/pkg/usr/lib/dari/login-event"

dpkg-deb --root-owner-group --build "$stage/pkg" "dari-storage-node_${version}_${arch}.deb"
echo "Built: dari-storage-node_${version}_${arch}.deb"
