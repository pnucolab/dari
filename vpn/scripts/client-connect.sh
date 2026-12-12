#!/bin/bash
# OpenVPN client-connect script (runs as nobody, also on session-token reconnects).
#  1. Rejects the connection unless the user is still enrolled for VPN: dari's agent deletes
#     /etc/qr/<user> when VPN access is revoked or the account is deactivated, so a client
#     reconnecting with a still-valid session token is turned away too.
#  2. Gives every device (username + IV_HWADDR) the same VPN IP on every reconnect, so
#     connections over the tunnel survive reconnects and server restarts. The n-th device gets
#     host n+2 of the subnet (host 1 is the server), in both the UDP and the TCP subnet. Devices
#     without IV_HWADDR, users over the device cap, or a full static range use the dynamic pool.
# Usage: client-connect.sh <server-subnet-cidr> <static-host-count> <max-devices-per-user> <dynamic-config-file>
set -u
PATH=/usr/sbin:/usr/bin:/sbin:/bin
# shellcheck source=netcalc.sh
. /etc/openvpn/scripts/netcalc.sh

QR_DIR=/etc/qr
MAP=/etc/openvpn/pki/ipmap/ip-map

subnet=$1 static_count=$2 max_devices=$3 config_file=$4

user=${common_name:-}
if ! [[ "$user" =~ ^[a-z][a-z0-9]{0,30}$ ]]; then
    echo "client-connect: rejecting invalid common name"
    exit 1
fi
if [ ! -e "$QR_DIR/$user" ]; then
    echo "client-connect: rejecting $user: VPN access not enabled or revoked"
    exit 1
fi

device=${IV_HWADDR:-}
[[ "$device" =~ ^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$ ]] || exit 0
device=${device,,}
device=${device//-/:}
key="$user|$device"

parse_cidr "$subnet" || exit 0
[[ "$static_count" =~ ^[0-9]+$ && "$max_devices" =~ ^[0-9]+$ ]] || exit 0

exec 9>>"$MAP.lock"
flock -w 10 9 || exit 0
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
    *) exit 0 ;;
esac
[[ "$index" =~ ^[0-9]+$ ]] && [ "$index" -lt "$static_count" ] || exit 0

echo "ifconfig-push $(int2ip $((CIDR_NET + 2 + index))) $(prefix2mask "$CIDR_PREFIX")" > "$config_file"
exit 0
