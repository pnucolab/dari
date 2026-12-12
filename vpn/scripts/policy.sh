#!/bin/bash
# Per-user forwarding policy (runs as root next to the OpenVPN servers, every 5 seconds).
#  - ipset dari_servers (hash:ip): managed server IPs from /vpn_policy/servers; VPN traffic to them
#    is masqueraded.
#  - ipset vpn_allow (hash:net,net): <client VPN IP>,<server IP> pairs built from the OpenVPN status
#    files (CN -> virtual IP) and /vpn_policy/acl ("<username> <server ip>" lines, written by dari's
#    agent). The FORWARD chain accepts new flows from the tunnel only for these pairs.
# Sets are rebuilt atomically (ipset restore into a temporary set + swap) and only when changed.
set -u
PATH=/usr/sbin:/usr/bin:/sbin:/bin

POLICY_DIR=${VPN_POLICY_DIR:-/vpn_policy}
STATUS_FILES=(/var/log/openvpn/status-udp.log /var/log/openvpn/status-tcp.log)
INTERVAL=5

IP_RE='^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$'

build_servers() {
    [ -f "$POLICY_DIR/servers" ] || return 0
    awk -v re="$IP_RE" '{ gsub(/\r/, "") } $1 ~ re && NF == 1 { print "add dari_servers_new " $1 }' \
        "$POLICY_DIR/servers" | sort -u
}

build_allow() {
    [ -f "$POLICY_DIR/acl" ] || return 0
    local files=()
    for f in "${STATUS_FILES[@]}"; do [ -f "$f" ] && files+=("$f"); done
    [ ${#files[@]} -gt 0 ] || return 0
    # status-version 2: CLIENT_LIST,<common name>,<real address>,<virtual address>,...
    awk -v re="$IP_RE" '
        FILENAME == ARGV[1] { gsub(/\r/, ""); if (NF == 2 && $1 ~ /^[a-z][a-z0-9]{0,30}$/ && $2 ~ re) acl[$1] = acl[$1] " " $2; next }
        {
            n = split($0, f, ",")
            if (f[1] != "CLIENT_LIST" || n < 4) next
            if (!(f[2] in acl) || f[4] !~ re) next
            m = split(acl[f[2]], ips, " ")
            for (i = 1; i <= m; i++) print "add vpn_allow_new " f[4] "," ips[i]
        }' "$POLICY_DIR/acl" "${files[@]}" | sort -u
}

apply() { # <set> <type> <entries>
    local set=$1 type=$2 entries=$3
    {
        echo "create ${set}_new $type family inet maxelem 1048576 -exist"
        echo "flush ${set}_new"
        [ -n "$entries" ] && printf '%s\n' "$entries"
        echo "swap ${set}_new $set"
        echo "destroy ${set}_new"
    } | ipset restore
}

last_servers="-" last_allow="-"
while true; do
    servers=$(build_servers)
    if [ "$servers" != "$last_servers" ]; then
        apply dari_servers hash:ip "$servers" && last_servers=$servers \
            && echo "policy: $(grep -c . <<< "$servers") managed server address(es)"
    fi
    allow=$(build_allow)
    if [ "$allow" != "$last_allow" ]; then
        apply vpn_allow hash:net,net "$allow" && last_allow=$allow \
            && echo "policy: $(grep -c . <<< "$allow") client/server pair(s) allowed"
    fi
    sleep "$INTERVAL"
done
