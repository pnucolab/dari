#!/bin/bash
# Build the dari-client deb package (needs dpkg-deb and docker for the static dari-node
# binary; set DARI_NODE_BIN=/path/to/dari-node to use a prebuilt one). The LDAP CA is not
# bundled: the node pins the CA announced by the DARI API on first configuration.
set -euo pipefail

cd "$(dirname "$0")"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

cp -a pkg "$stage/pkg"
./build-dari-node.sh "$stage/bin"
install -D -m 755 "$stage/bin/dari-node" "$stage/pkg/usr/lib/dari/dari-node"
mkdir -p "$stage/pkg/usr/bin"
ln -sf ../lib/dari/dari-node "$stage/pkg/usr/bin/nfssudo"
install -D -m 644 README.md "$stage/pkg/usr/share/doc/dari-client/README.md"

case "$(file -b "$stage/pkg/usr/lib/dari/dari-node")" in
    *x86-64*) arch=amd64 ;;
    *aarch64*) arch=arm64 ;;
    *) echo "unknown architecture of dari-node" >&2; exit 1 ;;
esac
sed -i "s/^Architecture: .*/Architecture: $arch/" "$stage/pkg/DEBIAN/control"

# all-smi (Apache-2.0, https://github.com/lablup/all-smi): static musl build, checksum pinned
ALLSMI_VERSION=0.31.3
case "$arch" in
    amd64) allsmi_asset=all-smi-linux-x86_64-musl.tar.gz; allsmi_sha=9059e005f57a6c187165686173082e725e61b49182f02e00f9226ce484828927 ;;
    arm64) allsmi_asset=all-smi-linux-aarch64-musl.tar.gz; allsmi_sha=a225880bdabe7a1f0641e4f64ba216bd5adbc3771976f89608dffc40ae203526 ;;
esac
curl -fsSL -o "$stage/$allsmi_asset" "https://github.com/lablup/all-smi/releases/download/v$ALLSMI_VERSION/$allsmi_asset"
echo "$allsmi_sha  $stage/$allsmi_asset" | sha256sum -c --quiet -
mkdir -p "$stage/allsmi"
tar -xzf "$stage/$allsmi_asset" -C "$stage/allsmi"
install -m 755 "$stage/allsmi/all-smi" "$stage/pkg/usr/lib/dari/all-smi"
curl -fsSL -o "$stage/pkg/usr/share/doc/dari-client/all-smi.LICENSE" \
    "https://raw.githubusercontent.com/lablup/all-smi/v$ALLSMI_VERSION/LICENSE"
version=$(sed -n 's/^Version: //p' "$stage/pkg/DEBIAN/control")

find "$stage/pkg" -type d -exec chmod 755 {} +
find "$stage/pkg" -type f -exec chmod 644 {} +
chmod 755 "$stage"/pkg/DEBIAN/{config,preinst,postinst,prerm,postrm} "$stage/pkg/usr/lib/dari/dari-node" "$stage/pkg/usr/lib/dari/all-smi" "$stage/pkg/usr/lib/dari/client/stats-push" \
    "$stage/pkg/usr/bin/dari-client-setup" "$stage/pkg/usr/lib/dari/client/node-sync" "$stage/pkg/usr/lib/dari/login-event"

dpkg-deb --root-owner-group --build "$stage/pkg" "dari-client_${version}_${arch}.deb"
echo "Built: dari-client_${version}_${arch}.deb"
