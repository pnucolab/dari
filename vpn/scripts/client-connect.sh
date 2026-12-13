#!/bin/bash
# shellcheck source-path=SCRIPTDIR
# OpenVPN client-connect script (runs as nobody, also on session-token reconnects).
#  1. Rejects the connection unless the user is still enrolled for VPN: dari's agent deletes
#     /etc/qr/<user> when VPN access is revoked or the account is deactivated, so a client
#     reconnecting with a still-valid session token is turned away too.
#  2. Gives every device (username + IV_HWADDR) the same VPN IP on every reconnect, so
#     connections over the tunnel survive reconnects and server restarts. The n-th device gets
#     host n+2 of the subnet (host 1 is the server), in both the UDP and the TCP subnet. Devices
#     without IV_HWADDR, users over the device cap, or a full static range use the dynamic pool.
#  3. Records the accepted connection (or the rejection, as auth_fail) in the event spool for
#     dari's access log (scripts/events.sh).
# Usage: client-connect.sh <server-subnet-cidr> <static-host-count> <max-devices-per-user> <udp|tcp> <dynamic-config-file>
set -u
PATH=/usr/sbin:/usr/bin:/sbin:/bin
# shellcheck source=events.sh
. /etc/openvpn/scripts/events.sh

QR_DIR=/etc/qr
MAP=/etc/openvpn/pki/ipmap/ip-map

subnet=$1 static_count=$2 max_devices=$3 proto=$4 config_file=$5
real_ip=${trusted_ip:-${trusted_ip6:-}}

# accept <vpn ip>: record the connection and let it through. Without an ifconfig-push the client
# gets the address OpenVPN already picked from the dynamic pool (ifconfig_pool_remote_ip).
accept() {
    vpn_event connect "$user" "$real_ip" "$1" "$proto"
    exit 0
}

reject() {
    echo "client-connect: rejecting ${user:-?}: $1"
    vpn_event auth_fail "$user" "$real_ip" - "$proto"
    exit 1
}

user=${common_name:-}
if ! [[ "$user" =~ ^[a-z][a-z0-9]{0,30}$ ]]; then
    user=""
    reject "invalid common name"
fi
[ -e "$QR_DIR/$user" ] || reject "VPN access not enabled or revoked"

pool_ip=${ifconfig_pool_remote_ip:-}
device=${IV_HWADDR:-}
[[ "$device" =~ ^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$ ]] || accept "$pool_ip"
device=${device,,}
device=${device//-/:}
key="$user|$device"

parse_cidr "$subnet" || accept "$pool_ip"
[[ "$static_count" =~ ^[0-9]+$ && "$max_devices" =~ ^[0-9]+$ ]] || accept "$pool_ip"

exec 9>>"$MAP.lock"
flock -w 10 9 || accept "$pool_ip"
touch "$MAP"
# map lines: "<user>|<hwaddr> <index>"
read -r state index < <(awk -v key="$key" -v prefix="$user|" -v max="$static_count" -v cap="$max_devices" '
    $1 == key { found = $2 }
    { used[$2] = 1; if (index($1, prefix) == 1) n++ }
    END {
        if (found != "") { print "have", found; exit }
        if (n >= cap) { print "cap"; exit }
        for (i = 0; i < max; i++) if (!(i in used)) { print "new", i; exit }
        print "full"
    }' "$MAP")

case "${state:-}" in
    have) ;;
    new) printf '%s %s\n' "$key" "$index" >> "$MAP" ;;
    *) accept "$pool_ip" ;;
esac
[[ "$index" =~ ^[0-9]+$ ]] && [ "$index" -lt "$static_count" ] || accept "$pool_ip"

ip=$(int2ip $((CIDR_NET + 2 + index)))
echo "ifconfig-push $ip $(prefix2mask "$CIDR_PREFIX")" > "$config_file"
accept "$ip"
