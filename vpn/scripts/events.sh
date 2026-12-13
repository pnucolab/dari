# shellcheck shell=bash
# shellcheck source-path=SCRIPTDIR
# VPN connection events for dari's access log (sourced by client-connect.sh, client-disconnect.sh
# and log-events.sh; all of them run as nobody).
# Every event is ONE line appended to $VPN_EVENTS (opened by path per event, one short write with
# O_APPEND), so dari's agent can take the file away at any time by renaming it and ingest it:
#   <unix epoch seconds> <event> <name> <real ip> <vpn ip> <proto>
#   event: connect | disconnect | auth_fail; name: VPN username; real ip: client's public IPv4 or
#   IPv6 address; vpn ip: tunnel IPv4; proto: udp | tcp. Unknown or invalid values are "-".
# shellcheck source=netcalc.sh
. /etc/openvpn/scripts/netcalc.sh

VPN_EVENTS=${VPN_EVENTS:-/var/spool/dari-vpn/events}

# is_ipv6 <lowercase address>: strict RFC 4291 text form (optionally with an embedded IPv4 tail)
is_ipv6() {
    local ip=$1 head tail part colons n=0
    local grp='^[0-9a-f]{1,4}(:[0-9a-f]{1,4})*$'
    [[ ${#ip} -le 45 && "$ip" =~ ^[0-9a-f:.]+$ ]] || return 1
    if [[ "$ip" == *.* ]]; then
        is_ipv4 "${ip##*:}" || return 1
        ip="${ip%:*}:0:0"                   # the IPv4 tail counts as two groups
    fi
    if [[ "$ip" == *::* ]]; then
        [[ "$ip" != *::*::* ]] || return 1
        head=${ip%%::*} tail=${ip#*::}
        for part in "$head" "$tail"; do
            [ -n "$part" ] || continue
            [[ "$part" =~ $grp ]] || return 1
            colons=${part//[^:]/}
            n=$((n + ${#colons} + 1))
        done
        [ "$n" -le 7 ]
    else
        [[ "$ip" =~ $grp ]] || return 1
        colons=${ip//[^:]/}
        [ "${#colons}" -eq 7 ]
    fi
}

# norm_ip <address> -> REPLY: IPv4, IPv4-mapped IPv6 as IPv4, IPv6 lowercased, otherwise "-"
norm_ip() {
    local ip=${1,,}
    REPLY=-
    if is_ipv4 "$ip"; then
        REPLY=$ip
    elif [[ "$ip" == ::ffff:* ]] && is_ipv4 "${ip#::ffff:}"; then
        REPLY=${ip#::ffff:}
    elif is_ipv6 "$ip"; then
        REPLY=$ip
    fi
}

# vpn_event <event> <name> <real ip> <vpn ip> <proto>
vpn_event() {
    local event=$1 name=$2 real vip=$4 proto=$5
    case "$event" in connect | disconnect | auth_fail) ;; *) return 1 ;; esac
    [[ "$name" =~ ^[a-z][a-z0-9]{0,30}$ ]] || name=-
    norm_ip "$3"
    real=$REPLY
    is_ipv4 "$vip" || vip=-
    case "$proto" in udp | tcp) ;; *) proto=- ;; esac
    (umask 077 && printf '%s %s %s %s %s %s\n' "${EPOCHSECONDS:-$(date +%s)}" "$event" "$name" "$real" "$vip" "$proto" \
        >> "$VPN_EVENTS") 2>/dev/null || true
}
