# syntax=docker/dockerfile:1
# DARI server: one static binary (`dari serve`, `dari agent`, `dari migrate`, `dari healthcheck`).

# --- build -----------------------------------------------------------------------------------
FROM rust:alpine AS build
# aws-lc-rs (rustls crypto provider) needs a C toolchain, cmake, clang and perl
RUN apk add --no-cache build-base musl-dev linux-headers cmake clang perl
WORKDIR /src

# Dependency layer: build all dependencies against stub sources so they stay cached until
# Cargo.toml / Cargo.lock change.
COPY Cargo.toml Cargo.lock ./
COPY crates/dari/Cargo.toml crates/dari/Cargo.toml
COPY crates/dari-oidc/Cargo.toml crates/dari-oidc/Cargo.toml
# other workspace members (only their manifests and stub targets: this image builds `-p dari`)
COPY crates/dari-node/Cargo.toml crates/dari-node/Cargo.toml
RUN mkdir -p crates/dari/src crates/dari-oidc/src crates/dari-node/src \
    && echo 'fn main() {}' > crates/dari/src/main.rs \
    && touch crates/dari-oidc/src/lib.rs crates/dari-node/src/lib.rs \
    && echo 'fn main() {}' > crates/dari-node/src/main.rs \
    && TARGET=$(rustc -vV | sed -n 's/^host: //p') \
    && RUSTFLAGS="-C target-feature=+crt-static" \
       cargo build --release --locked --target "$TARGET" -p dari \
    && rm -rf crates/dari/src crates/dari-oidc/src crates/dari-node/src

# Real sources (touch so cargo rebuilds the workspace crates over the stubs)
COPY crates crates
RUN find crates -name '*.rs' -exec touch {} + \
    && TARGET=$(rustc -vV | sed -n 's/^host: //p') \
    && RUSTFLAGS="-C target-feature=+crt-static" \
       cargo build --release --locked --target "$TARGET" -p dari \
    && cp "target/$TARGET/release/dari" /dari \
    && if readelf -d /dari | grep -q NEEDED; then echo "dari is not statically linked" >&2; exit 1; fi

# --- runtime ---------------------------------------------------------------------------------
FROM alpine:3
# iproute2, nftables and wg: only used by `dari site` (satellite) and `dari site-routes`; always
# run via execve, never through a shell
RUN apk upgrade --no-cache \
    && apk add --no-cache ca-certificates tzdata iproute2-minimal nftables wireguard-tools-wg
COPY --from=build /dari /usr/local/bin/dari
# admin listener socket directory (named volume `admin_sock`, shared with caddy-admin only): a new
# volume takes this owner/mode from the image
RUN install -d -o 10001 -g 10001 -m 0750 /run/dari-admin
ENV TZ=Asia/Seoul
# `serve` runs unprivileged; the agent service overrides the user (it needs root for chown).
USER 10001:10001
EXPOSE 8080
# healthcheck (`dari healthcheck`) is set per service in compose: the agent serves no HTTP
ENTRYPOINT ["/usr/local/bin/dari"]
CMD ["serve"]
