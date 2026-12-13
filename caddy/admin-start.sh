#!/bin/bash
# caddy-admin entrypoint: validate ADMIN_BIND / ADMIN_HOSTNAMES strictly, derive the site
# addresses and bind hosts for Caddyfile.admin, then exec Caddy. Invalid settings: refuse to start.
#   ADMIN_BIND      comma/space separated ip[:port] ([v6]:port for IPv6), default 127.0.0.1:9443;
#                   never a wildcard address
#   ADMIN_HOSTNAMES optional internal DNS names (served on every admin port)
set -euo pipefail

die() { echo "caddy-admin: $*" >&2; exit 1; }

octet='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'
ipv4_re="^($octet\.){3}$octet\$"
ipv6_re='^[0-9a-fA-F:.]{2,45}$'
port_re='^[1-9][0-9]{0,4}$'
host_re='^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$'

sites=() hosts=() ports=()
add_unique() { # <array name> <value>
    local -n arr=$1
    local v
    for v in "${arr[@]}"; do [ "$v" = "$2" ] && return 0; done
    arr+=("$2")
}

for item in ${ADMIN_BIND:-127.0.0.1:9443}; do
    item=${item%,}
    [ -n "$item" ] || continue
    ip="" port=9443
    if [[ "$item" =~ ^\[([^]]+)\](:([0-9]+))?$ ]]; then
        ip=${BASH_REMATCH[1]}
        [ -n "${BASH_REMATCH[3]}" ] && port=${BASH_REMATCH[3]}
        [[ "$ip" =~ $ipv6_re && "$ip" == *:* ]] || die "invalid IPv6 address in ADMIN_BIND: $item"
        site_host="[$ip]"
    elif [[ "$item" =~ ^([0-9.]+)(:([0-9]+))?$ ]]; then
        ip=${BASH_REMATCH[1]}
        [ -n "${BASH_REMATCH[3]}" ] && port=${BASH_REMATCH[3]}
        [[ "$ip" =~ $ipv4_re ]] || die "invalid IPv4 address in ADMIN_BIND: $item"
        site_host=$ip
    else
        die "invalid ADMIN_BIND entry: $item (ip:port)"
    fi
    case "$ip" in
        0.0.0.0 | :: | 0:0:0:0:0:0:0:0) die "ADMIN_BIND must not be a wildcard address: $item" ;;
    esac
    [[ "$port" =~ $port_re ]] && [ "$port" -le 65535 ] || die "invalid port in ADMIN_BIND: $item"
    add_unique sites "https://$site_host:$port"
    add_unique hosts "$ip"
    add_unique ports "$port"
done
[ ${#sites[@]} -gt 0 ] || die "ADMIN_BIND is empty"

for h in ${ADMIN_HOSTNAMES:-}; do
    h=${h%,}
    [ -n "$h" ] || continue
    [[ "$h" =~ $host_re && ! "$h" =~ ^[0-9.]+$ ]] || die "invalid host name in ADMIN_HOSTNAMES: $h"
    for port in "${ports[@]}"; do
        add_unique sites "https://${h,,}:$port"
    done
done

ADMIN_SITES=$(IFS=,; echo "${sites[*]}")
ADMIN_SITES=${ADMIN_SITES//,/, }
ADMIN_BIND_HOSTS="${hosts[*]}"
export ADMIN_SITES ADMIN_BIND_HOSTS
echo "caddy-admin: serving ${ADMIN_SITES} (bind ${ADMIN_BIND_HOSTS})"
exec caddy run --config /etc/caddy/Caddyfile.admin --adapter caddyfile
