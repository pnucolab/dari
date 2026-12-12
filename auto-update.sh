#!/bin/bash
# Apply security updates to every DARI service (no Python; needs docker compose and jq):
#  - pull newer upstream images (db)
#  - rebuild a locally built image (dari/agent, caddy+SPA, ldap, vpn) when the base image of its
#    final stage changed, when its Alpine packages have updates, or when it is older than
#    AUTO_UPDATE_REBUILD_DAYS (picks up new build-stage images: rust, node)
#  - recreate only the containers whose image changed
#  - restart services whose TLS certificate is due for renewal (vpn, ldap renew on start)
# VPN clients reconnect on their own with their session token and keep their IP.
set -euo pipefail
cd "$(dirname "$0")"

log() { logger -t dari-update "$*" 2>/dev/null || true; echo "$*"; }
envval() { grep -E "^$1=" .env | tail -n 1 | cut -d= -f2- || true; }

command -v jq >/dev/null || { log "error: jq is required (apt install jq)"; exit 1; }

REBUILD_DAYS=$(envval AUTO_UPDATE_REBUILD_DAYS)
REBUILD_DAYS=${REBUILD_DAYS:-7}

# "<service>\t<image>\t<dockerfile path>" for every locally built service
mapfile -t BUILT < <(docker compose config --format json | jq -r '
    .name as $project
    | .services | to_entries[] | select(.value.build != null)
    | .value.build as $b
    | [.key,
       (.value.image // "\($project)-\(.key)"),
       (($b.dockerfile // "Dockerfile") as $f | if ($f | startswith("/")) then $f else "\($b.context)/\($f)" end)]
    | @tsv')
if [ ${#BUILT[@]} -eq 0 ]; then
    log "error: could not list locally built services"
    exit 1
fi

# final_base <dockerfile> -> base image of the last stage ("" for scratch or an earlier stage)
final_base() {
    awk '
        toupper($1) == "FROM" {
            i = 2; while ($i ~ /^--/) i++
            base = $i; alias = (toupper($(i + 1)) == "AS") ? $(i + 2) : ""
            if (alias != "") stages[tolower(alias)] = 1
            last = base
        }
        END { if (last == "scratch" || (tolower(last) in stages)) print ""; else print last }' "$1"
}

running() { [ -n "$(docker compose ps --status running -q "$1")" ]; }

log "pulling upstream images"
docker compose pull -q --ignore-buildable

rebuild=()
for line in "${BUILT[@]}"; do
    IFS=$'\t' read -r svc image dockerfile <<< "$line"
    base=$(final_base "$dockerfile")
    reason=""
    if ! docker image inspect "$image" >/dev/null 2>&1; then
        reason="image missing"
    elif [ "$(( ($(date +%s) - $(date -d "$(docker image inspect -f '{{.Created}}' "$image")" +%s)) / 86400 ))" -ge "$REBUILD_DAYS" ]; then
        reason="older than $REBUILD_DAYS days"
    elif [ -n "$base" ]; then
        docker pull -q "$base" >/dev/null
        # an image built on the current base contains the base's top layer
        base_top=$(docker image inspect -f '{{json .RootFS.Layers}}' "$base" | jq -r '.[-1]')
        if ! docker image inspect -f '{{json .RootFS.Layers}}' "$image" | jq -e --arg l "$base_top" 'index($l) != null' >/dev/null; then
            reason="new $base base image"
        else
            # pending Alpine package updates (checked in a throw-away container of the image)
            pending=$(docker run --rm --user 0 --entrypoint sh "$image" -c \
                'apk update -q >/dev/null 2>&1 && apk upgrade --simulate 2>/dev/null | grep -c Upgrading' 2>/dev/null || true)
            [ "${pending:-0}" -gt 0 ] && reason="$pending package update(s)"
        fi
    fi
    if [ -n "$reason" ]; then
        log "$svc: rebuilding ($reason)"
        rebuild+=("$svc")
    fi
done

if [ ${#rebuild[@]} -gt 0 ]; then
    docker compose build --pull --no-cache "${rebuild[@]}"
fi

# Recreates every container whose image changed (pulled or rebuilt; the agent shares dari's
# image); untouched ones keep running
docker compose up -d --remove-orphans

# Certificates are renewed by the service's start script; restart when renewal is due
for svc_cert in "vpn:/etc/openvpn/pki/server.crt:VPN_CERT_RENEW_DAYS" \
                "ldap:/etc/openldap/certs/ldap.crt:LDAP_CERT_RENEW_DAYS"; do
    IFS=: read -r svc cert var <<< "$svc_cert"
    days=$(envval "$var")
    if running "$svc" && ! docker compose exec -T "$svc" openssl x509 -checkend $(( ${days:-60} * 86400 )) -noout -in "$cert" >/dev/null; then
        log "$svc: certificate renewal due, restarting"
        docker compose restart "$svc"
    fi
done

docker image prune -f >/dev/null
log "update check finished"
