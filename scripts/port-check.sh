#!/bin/bash
# DARI port review: compares the host's listening TCP/UDP sockets with the ports DARI is expected
# to publish (security review, "unneeded ports removed"). Run it on the DARI host, as root to see
# the owning processes.
set -euo pipefail
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

usage() {
    cat <<'EOF'
Usage: port-check.sh [--env-file FILE] [--allow PORT/PROTO]... [--no-docker] [-h]

Lists the listening TCP/UDP sockets of this host (ss -tuln) and compares them with the ports DARI
is expected to publish:
  80/tcp, 443/tcp        Caddy (public: portal, SSO, node API)
  443/udp                HTTP/3 (optional; not published by default)
  ADMIN_BIND/tcp         admin panel, internal only (default 127.0.0.1:9443)
  VPN_PORT/udp, /tcp     OpenVPN (default 1194)
  636/tcp                LDAPS for site satellites and nodes
  22/tcp                 sshd of the host
Sockets bound to loopback (127.0.0.0/8, ::1) are not reachable from outside and are ignored,
except ADMIN_BIND. Ports published by Docker are also read from `docker ps` (when the userland
proxy is disabled they have no listening socket).

Prints every unexpected listener on a non-loopback address and every expected port that is not
listening. Exit status: 0 = no unexpected listener, 1 = unexpected listeners found, 2 = usage
error.

Options:
  --env-file FILE     read ADMIN_BIND and VPN_PORT from FILE (KEY=VALUE lines; the file is parsed,
                      never sourced). Variables set in the environment take precedence, as in
                      docker compose.
  --allow PORT/PROTO  also accept this port on public addresses (e.g. --allow 68/udp for DHCP);
                      may be repeated
  --no-docker         do not ask Docker for published ports
  -h, --help          show this help
EOF
}

die() { echo "port-check: $*" >&2; exit 2; }

ENV_FILE=""
USE_DOCKER=1
ALLOW=()
while [ $# -gt 0 ]; do
    case "$1" in
        -h | --help) usage; exit 0 ;;
        --env-file) [ $# -ge 2 ] || die "--env-file needs a file"; ENV_FILE=$2; shift 2 ;;
        --env-file=*) ENV_FILE=${1#*=}; shift ;;
        --allow) [ $# -ge 2 ] || die "--allow needs PORT/PROTO"; ALLOW+=("$2"); shift 2 ;;
        --allow=*) ALLOW+=("${1#*=}"); shift ;;
        --no-docker) USE_DOCKER=0; shift ;;
        *) usage >&2; exit 2 ;;
    esac
done

valid_port() { [[ "$1" =~ ^[1-9][0-9]{0,4}$ ]] && [ "$1" -le 65535 ]; }
for a in "${ALLOW[@]}"; do
    if ! [[ "$a" =~ ^([0-9]+)/(tcp|udp)$ ]] || ! valid_port "${BASH_REMATCH[1]}"; then
        die "invalid --allow $a (expected PORT/tcp or PORT/udp)"
    fi
done

# env_file_value <KEY>: last KEY=VALUE of the env file (optional "export ", quotes stripped)
env_file_value() {
    local key=$1 line value="" found=1
    while IFS= read -r line || [ -n "$line" ]; do
        line=${line%$'\r'}
        [[ "$line" =~ ^[[:space:]]*(export[[:space:]]+)?${key}[[:space:]]*=[[:space:]]*(.*)$ ]] || continue
        value=${BASH_REMATCH[2]}
        if [[ "$value" =~ ^\"([^\"]*)\" || "$value" =~ ^\'([^\']*)\' ]]; then
            value=${BASH_REMATCH[1]}
        else
            value=${value%%[[:space:]]#*}
            value=${value%"${value##*[![:space:]]}"}
        fi
        found=0
    done < "$ENV_FILE"
    printf '%s' "$value"
    return $found
}

setting() { # <KEY> <default>
    local key=$1 value
    if [ -n "${!key:-}" ]; then
        printf '%s' "${!key}"
    elif [ -n "$ENV_FILE" ] && value=$(env_file_value "$key") && [ -n "$value" ]; then
        printf '%s' "$value"
    else
        printf '%s' "$2"
    fi
}

if [ -n "$ENV_FILE" ]; then
    [ -f "$ENV_FILE" ] && [ -r "$ENV_FILE" ] || die "cannot read $ENV_FILE"
fi
ADMIN_BIND_SET=$(setting ADMIN_BIND 127.0.0.1:9443)
VPN_PORT_SET=$(setting VPN_PORT 1194)
valid_port "$VPN_PORT_SET" || die "invalid VPN_PORT '$VPN_PORT_SET'"

IPV4_RE='^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$'
IPV6_RE='^[0-9a-f:.]+$'

# split_addr <addr:port | [v6]:port | *:port | addr%if:port> -> ADDR (lowercase, no brackets or
# interface) and PORT; fails on anything else
split_addr() {
    local s=${1,,}
    [[ "$s" =~ ^(.+):([0-9]+)$ ]] || return 1
    ADDR=${BASH_REMATCH[1]} PORT=${BASH_REMATCH[2]}
    ADDR=${ADDR#[}
    ADDR=${ADDR%%%*}
    ADDR=${ADDR%]}
    [ "$ADDR" = "*" ] && ADDR=0.0.0.0
    [[ "$ADDR" =~ $IPV4_RE || "$ADDR" =~ $IPV6_RE ]] || return 1
    valid_port "$PORT"
}

is_loopback() { [[ "$1" =~ ^127\. || "$1" == ::1 || "$1" == 0:0:0:0:0:0:0:1 || "$1" =~ ^::ffff:127\. ]]; }
is_wildcard() { [[ "$1" == 0.0.0.0 || "$1" == :: ]]; }

split_addr "$ADMIN_BIND_SET" || die "invalid ADMIN_BIND '$ADMIN_BIND_SET' (expected ip:port)"
ADMIN_ADDR=$ADDR ADMIN_PORT=$PORT

# --- collect listeners: "<proto> <addr> <port> <source/process>" ------------------------------
command -v ss >/dev/null || die "ss (iproute2) is required"
SS_OPTS=-Htuln
[ "$(id -u)" = 0 ] && SS_OPTS=-Htulpn

LISTENERS=()
while read -r netid _ _ _ local _ rest; do
    [ -n "${netid:-}" ] || continue
    split_addr "$local" || continue
    proc=""
    [[ "${rest:-}" =~ users:\(\(\"([^\"]+)\" ]] && proc=${BASH_REMATCH[1]}
    LISTENERS+=("$netid $ADDR $PORT ${proc:-?}")
done <<< "$(ss "$SS_OPTS")"

if [ "$USE_DOCKER" = 1 ] && command -v docker >/dev/null \
    && ports=$(docker ps --format '{{.Names}} {{.Ports}}' 2>/dev/null); then
    while read -r name list; do
        [ -n "${name:-}" ] || continue
        IFS=, read -ra items <<< "${list:-}"
        for item in "${items[@]}"; do
            item=${item# }
            # 0.0.0.0:80->80/tcp, [::]:1194->1194/udp, 127.0.0.1:9443->9443/tcp (ranges: a-b->c-d)
            [[ "$item" =~ ^(.+):([0-9]+)(-([0-9]+))?-\>[0-9-]+/(tcp|udp)$ ]] || continue
            hostpart=${BASH_REMATCH[1]} first=${BASH_REMATCH[2]} last=${BASH_REMATCH[4]:-${BASH_REMATCH[2]}}
            proto=${BASH_REMATCH[5]}
            split_addr "$hostpart:$first" || continue
            for ((p = first; p <= last && p <= 65535; p++)); do
                LISTENERS+=("$proto $ADDR $p docker:$name")
            done
        done
    done <<< "$ports"
fi

# --- compare ------------------------------------------------------------------------------------
[ "${#LISTENERS[@]}" -eq 0 ] || mapfile -t LISTENERS < <(printf '%s\n' "${LISTENERS[@]}" | sort -k1,1 -k3,3n -k2,2)
declare -A PUBLIC=(
    [80/tcp]="Caddy HTTP" [443/tcp]="Caddy HTTPS" [443/udp]="Caddy HTTP/3"
    ["$VPN_PORT_SET/udp"]="OpenVPN" ["$VPN_PORT_SET/tcp"]="OpenVPN"
    [636/tcp]="LDAPS" [22/tcp]="sshd (host)"
)
# shellcheck disable=SC2034  # false positive: read below as ${PUBLIC[$svc]}
for a in "${ALLOW[@]}"; do PUBLIC[$a]="allowed (--allow)"; done

declare -A SEEN=() REPORTED=()
unexpected=0
warnings=0
for l in "${LISTENERS[@]}"; do
    read -r proto addr port src <<< "$l"
    SEEN["$port/$proto"]+=" $addr"
    is_loopback "$addr" && continue
    key="$proto $addr $port"
    [ -z "${REPORTED[$key]:-}" ] || continue
    REPORTED[$key]=1
    if [ "$proto" = tcp ] && [ "$port" = "$ADMIN_PORT" ]; then
        if [ "$addr" = "$ADMIN_ADDR" ] || { is_wildcard "$addr" && is_wildcard "$ADMIN_ADDR"; }; then
            if is_wildcard "$ADMIN_ADDR"; then
                echo "WARNING   admin port $port/tcp listens on all interfaces ($addr, $src): set ADMIN_BIND to an internal address"
                warnings=$((warnings + 1))
            fi
            continue
        fi
        echo "UNEXPECTED $port/tcp on $addr ($src): the admin port must be bound to ADMIN_BIND=$ADMIN_BIND_SET only"
        unexpected=$((unexpected + 1))
        continue
    fi
    svc="$port/$proto"
    [ -n "${PUBLIC[$svc]:-}" ] && continue
    echo "UNEXPECTED $port/$proto on $addr ($src)"
    unexpected=$((unexpected + 1))
done

missing=0
check_expected() { # <port/proto> <label> [optional]
    if [ -z "${SEEN[$1]:-}" ]; then
        if [ "${3:-}" = optional ]; then
            echo "info      $1 ($2) not listening (optional)"
        else
            echo "MISSING   $1 ($2) not listening"
            missing=$((missing + 1))
        fi
    fi
}
check_expected 80/tcp "Caddy HTTP"
check_expected 443/tcp "Caddy HTTPS"
check_expected 443/udp "Caddy HTTP/3" optional
check_expected "$VPN_PORT_SET/udp" "OpenVPN, VPN_PORT"
check_expected "$VPN_PORT_SET/tcp" "OpenVPN, VPN_PORT"
check_expected 636/tcp "LDAPS"
check_expected 22/tcp "sshd (host)"
admin_ok=0
for addr in ${SEEN[$ADMIN_PORT/tcp]:-}; do
    { [ "$addr" = "$ADMIN_ADDR" ] || is_wildcard "$addr"; } && admin_ok=1
done
if [ "$admin_ok" = 0 ]; then
    echo "MISSING   $ADMIN_BIND_SET/tcp (admin panel, ADMIN_BIND) not listening"
    missing=$((missing + 1))
fi

echo "port-check: ${#REPORTED[@]} non-loopback listeners, $unexpected unexpected, $missing expected missing, $warnings warnings" \
    "(ADMIN_BIND=$ADMIN_BIND_SET, VPN_PORT=$VPN_PORT_SET)"
[ "$SS_OPTS" = -Htulpn ] || echo "port-check: run as root to see the processes owning the sockets"
[ "$unexpected" = 0 ]
