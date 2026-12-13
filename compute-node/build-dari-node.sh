#!/bin/bash
# Build the static (musl) dari-node binary in a rust:alpine container (same toolchain as
# server/Dockerfile) and copy it to <output dir>/dari-node. Used by the build.sh of both node
# packages. Set DARI_NODE_BIN to a prebuilt binary to skip the container build.
set -euo pipefail

out=${1:?usage: build-dari-node.sh <output dir>}
here=$(cd "$(dirname "$0")" && pwd)
server="$here/../server"
mkdir -p "$out"

if [ -n "${DARI_NODE_BIN:-}" ]; then
    install -m 755 "$DARI_NODE_BIN" "$out/dari-node"
    exit 0
fi

DOCKER_BUILDKIT=1 docker build --quiet --output "type=local,dest=$out" -f - "$server" <<'DOCKERFILE' >/dev/null
# syntax=docker/dockerfile:1
FROM rust:alpine AS build
RUN apk add --no-cache build-base musl-dev linux-headers cmake clang perl
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    TARGET=$(rustc -vV | sed -n 's/^host: //p') \
    && RUSTFLAGS="-C target-feature=+crt-static" \
       cargo build --release --locked --target "$TARGET" -p dari-node \
    && cp "target/$TARGET/release/dari-node" /dari-node \
    && if readelf -d /dari-node | grep -q NEEDED; then echo "dari-node is not statically linked" >&2; exit 1; fi

FROM scratch
COPY --from=build /dari-node /dari-node
DOCKERFILE
chmod 755 "$out/dari-node"
