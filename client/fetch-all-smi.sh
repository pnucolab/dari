#!/bin/bash
# fetch-all-smi.sh <arch> <bin dest> <license dest>: the pinned static all-smi build (Apache-2.0,
# https://github.com/lablup/all-smi), checksum verified; shared by dari-client and dari-storage-node.
set -euo pipefail
arch=$1 dest=$2 license=$3
ALLSMI_VERSION=0.31.3
case "$arch" in
    amd64) allsmi_asset=all-smi-linux-x86_64-musl.tar.gz; allsmi_sha=9059e005f57a6c187165686173082e725e61b49182f02e00f9226ce484828927 ;;
    arm64) allsmi_asset=all-smi-linux-aarch64-musl.tar.gz; allsmi_sha=a225880bdabe7a1f0641e4f64ba216bd5adbc3771976f89608dffc40ae203526 ;;
    *) echo "no all-smi build for $arch" >&2; exit 1 ;;
esac
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL -o "$tmp/$allsmi_asset" "https://github.com/lablup/all-smi/releases/download/v$ALLSMI_VERSION/$allsmi_asset"
echo "$allsmi_sha  $tmp/$allsmi_asset" | sha256sum -c --quiet -
tar -xzf "$tmp/$allsmi_asset" -C "$tmp"
install -D -m 755 "$tmp/all-smi" "$dest"
curl -fsSL -o "$tmp/LICENSE" "https://raw.githubusercontent.com/lablup/all-smi/v$ALLSMI_VERSION/LICENSE"
install -D -m 644 "$tmp/LICENSE" "$license"
