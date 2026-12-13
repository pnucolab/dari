# DARI web front: the Svelte SPA (static build) served by Caddy, which also terminates HTTPS and
# reverse-proxies the API/OIDC paths to dari. Build context: repository root
# (docker compose: build: {context: ., dockerfile: web/Dockerfile}).

FROM node:24-alpine AS build
ENV PNPM_HOME=/pnpm PATH=/pnpm:$PATH COREPACK_ENABLE_DOWNLOAD_PROMPT=0
RUN corepack enable
WORKDIR /src/frontend
COPY frontend/package.json frontend/pnpm-lock.yaml frontend/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY frontend/ ./
RUN pnpm run build
# The SPA boots from one inline <script>; allow exactly its hash(es) in script-src
RUN set -eu; \
    hashes=$(cat build/csp-script-hashes.txt); \
    echo "$hashes" | grep -Eqx "('sha256-[A-Za-z0-9+/]+={0,2}' ?)+" || { echo "bad csp-script-hashes.txt" >&2; exit 1; }; \
    printf 'header Content-Security-Policy "%s"\n' \
      "default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline'; script-src 'self' $hashes; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'" \
      > /src/csp.caddy; \
    rm -f build/csp-script-hashes.txt

FROM caddy:2-alpine
# bash: entrypoint of the admin site (service caddy-admin, caddy/admin-start.sh)
RUN apk upgrade --no-cache && apk add --no-cache bash
COPY caddy/Caddyfile /etc/caddy/Caddyfile
COPY caddy/Caddyfile.admin /etc/caddy/Caddyfile.admin
COPY --chmod=755 caddy/admin-start.sh /usr/local/bin/caddy-admin-start
COPY --from=build /src/csp.caddy /etc/caddy/csp.caddy
COPY --from=build /src/frontend/build /srv/www
