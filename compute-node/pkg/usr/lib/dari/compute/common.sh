# shellcheck shell=bash
# Shared helpers of the DARI node packages (dari-compute-node, dari-storage-node):
# configuration, DARI API access, strict validation of every value received from the API,
# and the WireGuard overlay that carries all NFS traffic (per-peer pre-shared keys make the
# tunnel quantum-resistant; the keys arrive over ML-KEM TLS from the DARI API).
# Sourced by the role scripts; expects ROLE (compute|storage) and CONF to be set.
# shellcheck disable=SC2153

DARI_DIR=/etc/dari
API_KEY_FILE=$DARI_DIR/api-key
WG_IF=dari
WG_CONF=/etc/wireguard/$WG_IF.conf
WG_KEY=/etc/wireguard/$WG_IF.key
GUARD_NFT=$DARI_DIR/guard.nft
PEERS_FILE=/run/dari/wg-peers           # "<overlay ip> <endpoint host>" per peer
# DARI API transport: TLS 1.3 with hybrid ML-KEM key exchange only (override with tls_groups)
DEFAULT_TLS_GROUPS=X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024

log() { logger -t "dari-$ROLE" -- "$*" 2>/dev/null || true; echo "dari-$ROLE: $*" >&2; }
die() { log "error: $*"; exit 1; }

# --- configuration (/etc/dari/<role>-node.conf, "key = value" lines) --------------------------
conf_get() { # <key> [default]
    local v
    v=$(sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*//p" "$CONF" 2>/dev/null | tail -n 1)
    v=${v%"${v##*[![:space:]]}"}
    printf '%s' "${v:-${2:-}}"
}

conf_set() { # <key> <value>  (value must already be validated)
    local tmp
    tmp=$(mktemp "$CONF.XXXXXX")
    if grep -q "^[[:space:]]*$1[[:space:]]*=" "$CONF" 2>/dev/null; then
        awk -v k="$1" -v v="$2" '$0 ~ "^[[:space:]]*" k "[[:space:]]*=" { print k " = " v; next } { print }' "$CONF" > "$tmp"
    else
        { cat "$CONF" 2>/dev/null; printf '%s = %s\n' "$1" "$2"; } > "$tmp"
    fi
    chmod 644 "$tmp"
    mv "$tmp" "$CONF"
}

# --- validation -----------------------------------------------------------------------------
IPV4_RE='^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])$'
valid_ipv4() { [[ "$1" =~ $IPV4_RE ]]; }
valid_host() { valid_ipv4 "$1" || [[ "$1" =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*$ && ${#1} -le 253 ]]; }
valid_port() { [[ "$1" =~ ^[0-9]{1,5}$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]; }
# absolute path of safe characters, no "..", not "/"
valid_path() { [[ "$1" =~ ^/[A-Za-z0-9._/-]+$ && "$1" != *..* && "$1" != "/" ]]; }
# mount points must not shadow system directories
valid_mount_point() {
    valid_path "$1" || return 1
    local rest=${1#/} top
    top=/${rest%%/*}
    case "$top" in
        /bin|/boot|/dev|/etc|/home|/lib|/lib32|/lib64|/libx32|/proc|/root|/run|/sbin|/sys|/usr|/var|/tmp|/snap|/lost+found) return 1 ;;
    esac
    return 0
}
valid_dn() { [[ "$1" =~ ^[A-Za-z]+=[A-Za-z0-9._-]+(,[A-Za-z]+=[A-Za-z0-9._-]+)*$ && ${#1} -le 512 ]]; }
valid_ldap_uri() {
    [[ "$1" =~ ^ldaps://([^/:]+)(:([0-9]{1,5}))?/?$ ]] || return 1
    local host=${BASH_REMATCH[1]} port=${BASH_REMATCH[3]}
    valid_host "$host" && { [ -z "$port" ] || valid_port "$port"; }
}
valid_api_url() {
    [[ "$1" =~ ^https://([^/:]+)(:([0-9]{1,5}))?(/[A-Za-z0-9._~/-]*)?$ ]] || return 1
    local host=${BASH_REMATCH[1]} port=${BASH_REMATCH[3]}
    valid_host "$host" && { [ -z "$port" ] || valid_port "$port"; }
}
valid_api_key() { [[ "$1" =~ ^[A-Za-z0-9._~+/=-]{16,256}$ ]]; }
# WireGuard keys: 32 bytes, base64
valid_wg_key() { [[ "$1" =~ ^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$ ]]; }
valid_tls_groups() { [[ "$1" =~ ^[A-Za-z0-9:_-]{1,256}$ ]]; }

# --- DARI API -------------------------------------------------------------------------------
load_api() {
    API_URL=$(conf_get api_url)
    API_URL=${API_URL%/}
    [ -n "$API_URL" ] || return 1
    valid_api_url "$API_URL" || die "invalid api_url in $CONF"
    [ -s "$API_KEY_FILE" ] || return 1
    API_KEY=$(head -n 1 "$API_KEY_FILE")
    valid_api_key "$API_KEY" || die "invalid API key in $API_KEY_FILE"
    TLS_GROUPS=$(conf_get tls_groups "$DEFAULT_TLS_GROUPS")
    valid_tls_groups "$TLS_GROUPS" || die "invalid tls_groups in $CONF"
    return 0
}

# api <GET|POST> <path> [json body] -> response body on stdout
# The key is passed to curl on stdin (-K -), never on the command line or in the URL.
api() {
    local method=$1 path=$2 body=${3:-}
    local args=(--proto "=https" --tlsv1.3 --curves "$TLS_GROUPS" -sS --fail --max-time 30
        --max-filesize 4194304 -X "$method" -H "Accept: application/json")
    [ -n "$body" ] && args+=(-H "Content-Type: application/json" --data-binary "$body")
    printf 'header = "Authorization: Bearer %s"\n' "$API_KEY" | curl -K - "${args[@]}" "$API_URL$path"
}

api_json() { # like api, but the response must be a JSON object
    local out
    out=$(api "$@") || { log "API call $1 $2 failed"; return 1; }
    jq -e 'type == "object"' >/dev/null 2>&1 <<< "$out" || { log "API call $1 $2: response is not a JSON object"; return 1; }
    printf '%s' "$out"
}

# write_if_changed <file> <mode> <content> -> returns 0 if the file was (re)written
write_if_changed() {
    local file=$1 mode=$2 content=$3 tmp
    if [ -f "$file" ] && [ "$(cat "$file")" == "$content" ]; then
        chmod "$mode" "$file"
        return 1
    fi
    tmp=$(mktemp "$file.XXXXXX")
    chmod "$mode" "$tmp"
    printf '%s\n' "$content" > "$tmp"
    mv "$tmp" "$file"
    return 0
}

# --- WireGuard overlay ----------------------------------------------------------------------
# Registers this node's public key with DARI and (re)writes /etc/wireguard/dari.conf from the
# returned address, port and peers (public key, pre-shared key, endpoint, /32 overlay address).
wg_sync() {
    local pub resp address port n i conf iface_part pk psk ep allowed host
    mkdir -p /etc/wireguard /run/dari
    chmod 700 /etc/wireguard
    if [ ! -s "$WG_KEY" ]; then
        (umask 077 && wg genkey > "$WG_KEY.tmp" && mv "$WG_KEY.tmp" "$WG_KEY")
        log "generated WireGuard key"
    fi
    chmod 600 "$WG_KEY"
    pub=$(wg pubkey < "$WG_KEY")
    resp=$(api_json POST /node/wireguard "$(jq -cn --arg k "$pub" '{public_key: $k}')") || return 1

    address=$(jq -r '.address // empty | tostring' <<< "$resp")
    port=$(jq -r '.listen_port // empty | tostring' <<< "$resp")
    [[ "$address" == */* ]] || address="$address/32"
    if ! valid_ipv4 "${address%/*}" || ! [[ "${address#*/}" =~ ^([8-9]|[12][0-9]|3[0-2])$ ]]; then
        log "WireGuard: invalid address from API"; return 1
    fi
    valid_port "$port" || { log "WireGuard: invalid listen_port from API"; return 1; }
    WG_ADDRESS=${address%/*}
    WG_PREFIX=${address#*/}

    iface_part="[Interface]
Address = $address
ListenPort = $port
PrivateKey = $(cat "$WG_KEY")
PostUp = nft -f $GUARD_NFT"
    conf="$iface_part"
    : > "$PEERS_FILE.tmp"
    n=$(jq -r '(.peers // []) | if type == "array" then length else 0 end' <<< "$resp")
    for ((i = 0; i < n; i++)); do
        pk=$(jq -r ".peers[$i].public_key // empty" <<< "$resp")
        psk=$(jq -r ".peers[$i].preshared_key // empty" <<< "$resp")
        ep=$(jq -r ".peers[$i].endpoint // empty" <<< "$resp")
        allowed=$(jq -r ".peers[$i].allowed_ips // [] | if type == \"array\" then join(\",\") else tostring end" <<< "$resp")
        allowed=${allowed// /}
        if ! valid_wg_key "$pk" || ! valid_wg_key "$psk"; then
            log "WireGuard: skipping peer $i (invalid key)"; continue
        fi
        # only single overlay addresses: a peer must never capture other routes
        [[ "$allowed" != *,* ]] || { log "WireGuard: skipping peer $i (more than one allowed IP)"; continue; }
        [[ "$allowed" == */* ]] || allowed="$allowed/32"
        if [[ "${allowed#*/}" != 32 ]] || ! valid_ipv4 "${allowed%/*}"; then
            log "WireGuard: skipping peer $i (allowed_ips must be one /32)"; continue
        fi
        host=""
        if [ -n "$ep" ]; then
            local ep_port=""
            [[ "$ep" =~ ^([^:]+):([0-9]{1,5})$ ]] && host=${BASH_REMATCH[1]} ep_port=${BASH_REMATCH[2]}
            if [ -z "$ep_port" ] || ! valid_host "$host" || ! valid_port "$ep_port"; then
                log "WireGuard: skipping peer $i (invalid endpoint)"; continue
            fi
        fi
        conf+="

[Peer]
PublicKey = $pk
PresharedKey = $psk
AllowedIPs = $allowed
PersistentKeepalive = 25"
        [ -n "$ep" ] && conf+="
Endpoint = $ep"
        printf '%s %s\n' "${allowed%/*}" "$host" >> "$PEERS_FILE.tmp"
    done
    mv "$PEERS_FILE.tmp" "$PEERS_FILE"

    write_guard
    local old_iface=""
    [ -f "$WG_CONF" ] && old_iface=$(sed '/^\[Peer\]/,$d' "$WG_CONF")
    if write_if_changed "$WG_CONF" 600 "$conf"; then
        if ip link show "$WG_IF" >/dev/null 2>&1 && [ "$(printf '%s\n' "$iface_part" | sed '/^$/d')" == "$(printf '%s\n' "$old_iface" | sed '/^$/d')" ]; then
            wg syncconf "$WG_IF" <(wg-quick strip "$WG_IF") && log "WireGuard peers updated ($n)"
        else
            systemctl enable "wg-quick@$WG_IF" >/dev/null 2>&1 || true
            systemctl restart "wg-quick@$WG_IF" && log "WireGuard interface $WG_IF up ($address, $n peers)"
        fi
    elif ! ip link show "$WG_IF" >/dev/null 2>&1; then
        systemctl enable "wg-quick@$WG_IF" >/dev/null 2>&1 || true
        systemctl restart "wg-quick@$WG_IF" || log "WireGuard: could not start wg-quick@$WG_IF"
    fi
    return 0
}

# Drop packets that claim an overlay source address but did not come through the tunnel
# (NFS uses sec=sys, so the overlay source address is what grants access).
write_guard() {
    local net mask_int a b c d ip_int
    IFS=. read -r a b c d <<< "$WG_ADDRESS"
    ip_int=$(( (a << 24) | (b << 16) | (c << 8) | d ))
    mask_int=$(( (0xFFFFFFFF << (32 - WG_PREFIX)) & 0xFFFFFFFF ))
    net=$(( ip_int & mask_int ))
    net="$(( (net >> 24) & 255 )).$(( (net >> 16) & 255 )).$(( (net >> 8) & 255 )).$(( net & 255 ))/$WG_PREFIX"
    if write_if_changed "$GUARD_NFT" 644 "table inet dari_guard
delete table inet dari_guard
table inet dari_guard {
	chain input {
		type filter hook input priority filter - 10; policy accept;
		iifname != \"$WG_IF\" ip saddr $net drop
	}
}"; then
        nft -f "$GUARD_NFT" || log "could not load nftables guard $GUARD_NFT"
    fi
}

# to_overlay <ip> -> overlay address of a WireGuard peer: the ip itself if it is a peer's overlay
# address, or the overlay address of the peer whose endpoint is that ip. Fails otherwise, so NFS
# traffic never leaves the tunnel.
to_overlay() {
    valid_ipv4 "$1" || return 1
    [ -f "$PEERS_FILE" ] || return 1
    awk -v ip="$1" '$1 == ip { print $1; found = 1; exit } $2 == ip && !m { m = $1 } END { if (!found && m) print m; else if (!found) exit 1 }' "$PEERS_FILE"
}
