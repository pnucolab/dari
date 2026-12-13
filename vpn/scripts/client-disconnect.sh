#!/bin/bash
# shellcheck source-path=SCRIPTDIR
# OpenVPN client-disconnect script (runs as nobody; OpenVPN calls it only for clients whose
# client-connect succeeded): records the disconnect in the event spool for dari's access log.
# Usage: client-disconnect.sh <udp|tcp>
set -u
PATH=/usr/sbin:/usr/bin:/sbin:/bin
# shellcheck source=events.sh
. /etc/openvpn/scripts/events.sh

vpn_event disconnect "${common_name:-}" "${trusted_ip:-${trusted_ip6:-}}" \
    "${ifconfig_pool_remote_ip:-}" "${1:-}"
exit 0
