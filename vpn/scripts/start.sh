#!/bin/bash
# shellcheck source-path=SCRIPTDIR
# DARI OpenVPN (post-quantum only): PKI, client profile, firewall/policy, UDP + TCP servers.
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin
cd /etc/openvpn
# shellcheck source=netcalc.sh
. /etc/openvpn/scripts/netcalc.sh

LDAP_BASE_DN=${LDAP_BASE_DN:-dc=${LDAP_DOMAIN//./,dc=}}
VPN_SUBNET=${VPN_SUBNET:-10.8.0.0/20}
VPN_SESSION_LIFETIME=${VPN_SESSION_LIFETIME:-43200}
VPN_SESSION_RENEWAL=${VPN_SESSION_RENEWAL:-3600}
VPN_CERT_RENEW_DAYS=${VPN_CERT_RENEW_DAYS:-60}
VPN_MAX_DEVICES=${VPN_MAX_DEVICES:-5}
# port clients connect to (host port of the container's 1194), written into the profile
VPN_PORT=${VPN_PORT:-1194}
# ports clients connect to (behind a port-forwarding firewall they may differ from VPN_PORT);
# "off" leaves that protocol out of the client profile
VPN_UDP_PORT=${VPN_UDP_PORT:-$VPN_PORT}
VPN_TCP_PORT=${VPN_TCP_PORT:-$VPN_PORT}
PKI=/etc/openvpn/pki
LEGACY=/etc/openvpn/legacy          # ./db/vpn_easy_rsa of the previous (easy-rsa) version, read-only
IPMAP_DIR=$PKI/ipmap
PROFILE=/etc/ovpn/client.ovpn
MGMT_DIR=/run/openvpn
SPOOL_DIR=/var/spool/dari-vpn

log() { echo "vpn: $*"; }

for v in VPN_SESSION_LIFETIME VPN_SESSION_RENEWAL VPN_CERT_RENEW_DAYS VPN_MAX_DEVICES; do
    [[ "${!v}" =~ ^[0-9]+$ ]] || { log "error: $v must be a number"; exit 1; }
done
[[ "$VPN_PORT" =~ ^[1-9][0-9]{0,4}$ ]] && [ "$VPN_PORT" -le 65535 ] \
    || { log "error: VPN_PORT must be a port number (1-65535)"; exit 1; }
for p in "$VPN_UDP_PORT" "$VPN_TCP_PORT"; do
    [ "$p" = off ] && continue
    [[ "$p" =~ ^[1-9][0-9]{0,4}$ ]] && [ "$p" -le 65535 ] \
        || { log "error: VPN_UDP_PORT and VPN_TCP_PORT must be port numbers (1-65535) or off"; exit 1; }
done
[ "$VPN_UDP_PORT" = off ] && [ "$VPN_TCP_PORT" = off ] \
    && { log "error: VPN_UDP_PORT and VPN_TCP_PORT cannot both be off"; exit 1; }

# pam_exec does not pass the container environment to scripts/ldap-auth.sh
printf 'LDAP_BASE_DN=%s\n' "$LDAP_BASE_DN" > /etc/openvpn/ldap-auth.conf

# --- PKI: ML-DSA-65 CA (10 years) + server certificate (825 days), tls-crypt and token keys --------
is_mldsa() { grep -q 'Public Key Algorithm: ML-DSA-65' <<< "$(openssl x509 -in "$1" -noout -text 2>/dev/null)"; }

issue_server_cert() {
    local tmp
    tmp=$(mktemp -d)
    openssl req -new -newkey ML-DSA-65 -nodes -subj "/CN=server" \
        -keyout "$tmp/server.key" -out "$tmp/server.csr" 2>/dev/null
    printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > "$tmp/ext"
    openssl x509 -req -in "$tmp/server.csr" -CA "$PKI/ca.crt" -CAkey "$PKI/ca.key" \
        -CAserial "$PKI/ca.srl" -CAcreateserial -days 825 -extfile "$tmp/ext" \
        -out "$tmp/server.crt" 2>/dev/null
    install -m 600 "$tmp/server.key" "$PKI/server.key"
    install -m 644 "$tmp/server.crt" "$PKI/server.crt"
    rm -rf "$tmp"
}

mkdir -p "$PKI" /var/log/openvpn "$MGMT_DIR"
chmod 711 "$PKI"
if [ ! -f "$PKI/ca.crt" ] || [ ! -f "$PKI/ca.key" ] || ! is_mldsa "$PKI/ca.crt"; then
    if [ -n "$(find "$PKI" -maxdepth 1 -type f -print -quit)" ]; then
        backup="$PKI/backup-$(date +%Y%m%d%H%M%S)"
        log "replacing the classical VPN PKI with ML-DSA-65 (old files kept in $backup)"
        mkdir -m 700 "$backup"
        find "$PKI" -maxdepth 1 -type f -exec mv {} "$backup/" \;
    fi
    log "generating ML-DSA-65 VPN CA, server certificate, tls-crypt and session token keys"
    (umask 077 && openssl req -x509 -newkey ML-DSA-65 -nodes -days 3650 -subj "/CN=DARI VPN CA" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -keyout "$PKI/ca.key" -out "$PKI/ca.crt" 2>/dev/null)
    chmod 644 "$PKI/ca.crt"
    issue_server_cert
    rm -f "$PKI/tc.key" "$PKI/auth-token.key"
fi
# Renew the server certificate well before it expires (clients trust the CA, so this is seamless);
# auto-update.sh restarts the container when renewal is due.
if [ ! -f "$PKI/server.crt" ] || ! is_mldsa "$PKI/server.crt" \
    || ! openssl verify -CAfile "$PKI/ca.crt" "$PKI/server.crt" >/dev/null 2>&1 \
    || ! openssl x509 -checkend $((VPN_CERT_RENEW_DAYS * 86400)) -noout -in "$PKI/server.crt" >/dev/null; then
    log "issuing VPN server certificate"
    issue_server_cert
fi
# tls-crypt key (encrypts the control channel) and session token secret (lets clients reconnect
# without OTP, also across server restarts)
[ -f "$PKI/tc.key" ] || (umask 077 && openvpn --genkey tls-crypt "$PKI/tc.key")
[ -f "$PKI/auth-token.key" ] || (umask 077 && openvpn --genkey auth-token "$PKI/auth-token.key")

# --- per-device IP map (client-connect runs as nobody) ----------------------------------------
mkdir -p "$IPMAP_DIR"
if [ ! -f "$IPMAP_DIR/ip-map" ] && [ -f "$LEGACY/ip-map.json" ]; then
    log "migrating per-device VPN IPs from the previous version"
    jq -r 'to_entries[] | "\(.key) \(.value)"' "$LEGACY/ip-map.json" 2>/dev/null \
        | while read -r key index; do
            user=${key%%|*} device=${key#*|}
            [[ "$user" =~ ^[a-z][a-z0-9]{0,30}$ ]] || continue
            [[ "$device" =~ ^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$ ]] || continue
            [[ "$index" =~ ^[0-9]+$ ]] || continue
            device=${device,,}
            printf '%s|%s %s\n' "$user" "${device//-/:}" "$index"
        done | awk '!seen[$1]++ && !used[$2]++' > "$IPMAP_DIR/ip-map.tmp"
    mv "$IPMAP_DIR/ip-map.tmp" "$IPMAP_DIR/ip-map"
fi
touch "$IPMAP_DIR/ip-map" "$IPMAP_DIR/ip-map.lock"
chown -R nobody:nogroup "$IPMAP_DIR"
chmod 700 "$IPMAP_DIR"

# --- event spool for dari's access log (scripts/events.sh) -----------------------------------
# Written by the client-connect/-disconnect scripts and the log filters (all nobody); dari's agent
# (root, DAC_OVERRIDE) takes the events file away by renaming it and ingests it.
mkdir -p "$SPOOL_DIR"
chown nobody:nogroup "$SPOOL_DIR"
chmod 700 "$SPOOL_DIR"
chown -h nobody:nogroup "$SPOOL_DIR/events" 2>/dev/null || true

# --- subnets: VPN_SUBNET is split in half, first half UDP clients, second half TCP clients ------
# In each half the first 3/4 of the hosts are fixed per-device IPs (scripts/client-connect.sh),
# the rest is a dynamic pool for devices that do not send a device id.
parse_cidr "$VPN_SUBNET" || { log "error: invalid VPN_SUBNET $VPN_SUBNET"; exit 1; }
[ "$CIDR_PREFIX" -le 28 ] || { log "error: VPN_SUBNET must be /28 or larger"; exit 1; }
VPN_NET=$CIDR_NET VPN_PREFIX=$CIDR_PREFIX
VPN_CIDR="$(int2ip "$VPN_NET")/$VPN_PREFIX"
HALF_PREFIX=$((VPN_PREFIX + 1))
HALF_SIZE=$((1 << (32 - HALF_PREFIX)))
HALF_MASK=$(prefix2mask "$HALF_PREFIX")
STATIC_COUNT=$(( (HALF_SIZE - 2 - 1) * 3 / 4 ))
half() { # <0|1> -> "<cidr> <network> <pool-first> <pool-last>"
    local net=$((VPN_NET + $1 * HALF_SIZE))
    echo "$(int2ip "$net")/$HALF_PREFIX $(int2ip "$net") $(int2ip $((net + 2 + STATIC_COUNT))) $(int2ip $((net + HALF_SIZE - 2)))"
}
read -r UDP_CIDR UDP_NET UDP_POOL_FIRST UDP_POOL_LAST < <(half 0)
read -r TCP_CIDR TCP_NET TCP_POOL_FIRST TCP_POOL_LAST < <(half 1)

# --- client profile ---------------------------------------------------------------------------
if [ -n "${SITE_DOMAIN:-}" ]; then
    log "writing client profile $PROFILE"
    # the client offers the server's (post-quantum) key exchange groups: some clients (OpenVPN
    # Connect) offer only classical groups unless the profile names them
    TLS_GROUPS=$(sed -n "s/^tls-groups //p" /etc/openvpn/server.conf)
    REMOTES=""
    [ "$VPN_UDP_PORT" = off ] || REMOTES+="remote ${SITE_DOMAIN} ${VPN_UDP_PORT} udp"$'\n'
    [ "$VPN_TCP_PORT" = off ] || REMOTES+="remote ${SITE_DOMAIN} ${VPN_TCP_PORT} tcp"$'\n'
    cat > "$PROFILE.tmp" <<EOF
# DARI VPN profile (post-quantum: ML-KEM key exchange, ML-DSA-65 server certificate).
# Requires OpenVPN >= 2.6.14 or 2.7 built with OpenSSL >= 3.5 (or OpenVPN Connect built on
# OpenSSL >= 3.5). Older clients fail the TLS handshake.
client
setenv CLIENT_CERT 0
nobind
dev tun
${REMOTES}server-poll-timeout 5
connect-retry 1 10
resolv-retry infinite
persist-tun
push-peer-info
remote-cert-tls server
verify-x509-name server name
tls-version-min 1.3
${TLS_GROUPS:+tls-groups $TLS_GROUPS}
data-ciphers AES-256-GCM:CHACHA20-POLY1305
verb 3
auth-user-pass
auth-nocache
static-challenge "Enter OTP:" 1
<ca>
$(cat "$PKI/ca.crt")
</ca>
<tls-crypt>
$(cat "$PKI/tc.key")
</tls-crypt>
EOF
    chmod 644 "$PROFILE.tmp"
    mv "$PROFILE.tmp" "$PROFILE"
fi

# --- firewall ---------------------------------------------------------------------------------
# New flows from VPN clients are dropped unless the (client IP, server IP) pair is in vpn_allow
# (scripts/policy.sh) or they go to VPN_NAT_HOSTS on 80/443. Traffic to managed servers
# (dari_servers) and to the NAT hosts is masqueraded.
ipset create vpn_allow hash:net,net family inet maxelem 1048576 -exist
ipset create dari_servers hash:ip family inet maxelem 1048576 -exist
iptables -N DARI_FWD 2>/dev/null || iptables -F DARI_FWD
iptables -t nat -N DARI_NAT 2>/dev/null || iptables -t nat -F DARI_NAT
iptables -C FORWARD -j DARI_FWD 2>/dev/null || iptables -I FORWARD 1 -j DARI_FWD
iptables -t nat -C POSTROUTING -j DARI_NAT 2>/dev/null || iptables -t nat -I POSTROUTING 1 -j DARI_NAT
iptables -A DARI_FWD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A DARI_FWD -i tun+ -m set --match-set vpn_allow src,dst -j ACCEPT
iptables -t nat -A DARI_NAT -s "$VPN_CIDR" -m set --match-set dari_servers dst -j MASQUERADE
for host in ${VPN_NAT_HOSTS//,/ }; do
    for gate_ip in $(dig +short "$host" | grep -E '^[0-9.]+$' || true); do
        is_ipv4 "$gate_ip" || continue
        iptables -A DARI_FWD -i tun+ -d "$gate_ip" -p tcp -m multiport --dports 80,443 -j ACCEPT
        iptables -t nat -A DARI_NAT -s "$VPN_CIDR" -d "$gate_ip" -p tcp -m multiport --dports 80,443 -j MASQUERADE
    done
done
iptables -A DARI_FWD -i tun+ -j DROP
iptables -A DARI_FWD -o tun+ -j DROP

/etc/openvpn/scripts/policy.sh &

# --- servers ----------------------------------------------------------------------------------
# Options shared by both servers: pushed routes and session tokens
COMMON_ARGS=(--auth-gen-token "$VPN_SESSION_LIFETIME" "$VPN_SESSION_RENEWAL"
    --auth-gen-token-secret "$PKI/auth-token.key")
for cidr in ${VPN_PUSH_ROUTES//,/ }; do
    parse_cidr "$cidr" || { log "error: invalid route $cidr in VPN_PUSH_ROUTES"; exit 1; }
    COMMON_ARGS+=(--push "route $(int2ip "$CIDR_NET") $(prefix2mask "$CIDR_PREFIX")")
done

# TCP fallback server for networks that block UDP
sed -e 's/^proto udp$/proto tcp-server/' \
    -e 's/^dev tun0$/dev tun1/' \
    -e '/^explicit-exit-notify/d' \
    -e 's#status-udp.log#status-tcp.log#' \
    -e 's#/run/openvpn/udp.sock#/run/openvpn/tcp.sock#' \
    /etc/openvpn/server.conf > /etc/openvpn/server-tcp.conf
rm -f "$MGMT_DIR/udp.sock" "$MGMT_DIR/tcp.sock"

# Each server's output goes through scripts/log-events.sh (as nobody, a process substitution):
# every line is passed on to docker logs unchanged and failed logins are recorded in the event
# spool; client-connect.sh and client-disconnect.sh record connects and disconnects there. The
# filters are not jobs: the auth-pam plugin's root helper outlives a killed server and keeps the
# pipe open, so only the openvpn processes themselves are waited for.
SCRIPTS=/etc/openvpn/scripts
openvpn --config /etc/openvpn/server.conf "${COMMON_ARGS[@]}" \
    --server "$UDP_NET" "$HALF_MASK" nopool --ifconfig-pool "$UDP_POOL_FIRST" "$UDP_POOL_LAST" "$HALF_MASK" \
    --client-connect "$SCRIPTS/client-connect.sh $UDP_CIDR $STATIC_COUNT $VPN_MAX_DEVICES udp" \
    --client-disconnect "$SCRIPTS/client-disconnect.sh udp" \
    > >(su-exec nobody:nogroup "$SCRIPTS/log-events.sh" udp) 2>&1 &
openvpn --config /etc/openvpn/server-tcp.conf "${COMMON_ARGS[@]}" \
    --server "$TCP_NET" "$HALF_MASK" nopool --ifconfig-pool "$TCP_POOL_FIRST" "$TCP_POOL_LAST" "$HALF_MASK" \
    --client-connect "$SCRIPTS/client-connect.sh $TCP_CIDR $STATIC_COUNT $VPN_MAX_DEVICES tcp" \
    --client-disconnect "$SCRIPTS/client-disconnect.sh tcp" \
    > >(su-exec nobody:nogroup "$SCRIPTS/log-events.sh" tcp) 2>&1 &

# On docker stop, let both servers shut down cleanly so they tell clients to reconnect right away
# (explicit-exit-notify) instead of clients waiting for ping-restart. The short sleeps let the log
# filters pass on the servers' last lines before the container ends.
trap 'kill -TERM $(jobs -p) 2>/dev/null; wait; sleep 1; exit 0' TERM INT

# Exit when a server (or the policy loop) dies so Docker restarts the container
wait -n || true
sleep 1
exit 1
