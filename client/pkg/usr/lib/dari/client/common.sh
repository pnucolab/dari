# shellcheck shell=bash
# Shared helpers of the DARI node packages (dari-client, dari-storage-node):
# configuration, DARI API access, strict validation of every value received from the API,
# LDAP (nslcd with replica/central failover and a pinned CA bundle) and the static routes to the
# other sites' NFS subnets (via this building's DARI site satellite; nodes run no WireGuard).
# Sourced by the role scripts; expects ROLE (compute|storage) and CONF to be set, optionally
# PKG (package name, default dari-$ROLE-node) and LOG_TAG (default dari-$ROLE).
# shellcheck disable=SC2153

DARI_DIR=/etc/dari
STATE_DIR=/var/lib/dari
API_KEY_FILE=$DARI_DIR/api-key
LDAP_CA=$DARI_DIR/ldap-ca.crt            # pinned CA bundle (central CA + this site's replica CA)
LDAP_CA_ANCHOR=$DARI_DIR/ldap-ca.anchor  # SHA-256 fingerprint of the pinned central CA
LDAP_BIND=$DARI_DIR/ldap-bind            # line 1: bind DN, line 2: password (0600)
NSLCD_CONF=/etc/nslcd.conf
ROUTES_STATE=$STATE_DIR/routes           # last good "subnet via" list from DARI
# routes installed by DARI carry this routing protocol number; no other route is ever touched
ROUTE_PROTO=222
LDAP_CA_MAX=8
# DARI API transport: TLS 1.3 with hybrid ML-KEM key exchange only (override with tls_groups)
DEFAULT_TLS_GROUPS=X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024
DARI_NODE=/usr/lib/dari/dari-node
# relay transport: "<local port> <host> <port>" per LDAP server, read by dari-ldap-relay.service
LDAP_RELAY_SPEC=$DARI_DIR/ldap-relay
CLIENT_KEY=$DARI_DIR/client.key           # LDAPS client certificate (mutual TLS; dari-node client-cert)
CLIENT_CERT=$DARI_DIR/client.crt
LOGIN_SPOOL=/var/spool/dari/logins       # session openings recorded by the PAM hook (login-event)
LDAP_RELAY_PORT=16389                    # first local port (127.0.0.1 only; 3389 would collide with RDP)

: "${PKG:=dari-$ROLE-node}" "${LOG_TAG:=dari-$ROLE}"
log() { logger -t "$LOG_TAG" -- "$*" 2>/dev/null || true; echo "$LOG_TAG: $*" >&2; }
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
valid_username() { [[ "$1" =~ ^[a-z][a-z0-9]{0,30}$ ]]; }
valid_groupname() { [[ "$1" =~ ^[a-z][a-z0-9_-]{0,30}$ ]]; }
valid_bool() { [ "$1" = true ] || [ "$1" = false ]; }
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
# ldaps://host[:port] with a DNS name, an IPv4 address or a bracketed IPv6 address; no path
# (one trailing "/" is tolerated in the local configuration and stripped by norm_ldap_uri)
valid_ldap_uri() {
    local hp=${1#ldaps://} host port
    [ "$hp" != "$1" ] || return 1
    if [[ "$hp" =~ ^\[([0-9A-Fa-f:.]{2,45})\](:([0-9]{1,5}))?$ ]]; then
        host=${BASH_REMATCH[1]} port=${BASH_REMATCH[3]}
        [[ "$host" == *:* ]] || return 1
    elif [[ "$hp" =~ ^([A-Za-z0-9.-]+)(:([0-9]{1,5}))?$ ]]; then
        host=${BASH_REMATCH[1]} port=${BASH_REMATCH[3]}
        valid_host "$host" || return 1
    else
        return 1
    fi
    [ -z "$port" ] || valid_port "$port"
}
norm_ldap_uri() { local u=$1; u=${u%/}; valid_ldap_uri "$u" && printf '%s' "$u"; }
valid_api_url() {
    [[ "$1" =~ ^https://([^/:]+)(:([0-9]{1,5}))?(/[A-Za-z0-9._~/-]*)?$ ]] || return 1
    local host=${BASH_REMATCH[1]} port=${BASH_REMATCH[3]}
    valid_host "$host" && { [ -z "$port" ] || valid_port "$port"; }
}
valid_api_key() { [[ "$1" =~ ^[A-Za-z0-9._~+/=-]{16,256}$ ]]; }
valid_tls_groups() { [[ "$1" =~ ^[A-Za-z0-9:_-]{1,256}$ ]]; }

# --- IPv4 arithmetic ------------------------------------------------------------------------
ip2int() { local a b c d; IFS=. read -r a b c d <<< "$1"; printf '%s' $(( (a << 24) | (b << 16) | (c << 8) | d )); }
prefix_mask() { printf '%s' $(( (0xFFFFFFFF << (32 - $1)) & 0xFFFFFFFF )); }
# strict IPv4 network in CIDR notation: host bits zero, prefix 8..32 (never a default route)
valid_cidr4() {
    [[ "$1" =~ ^([0-9.]+)/([0-9]{1,2})$ ]] || return 1
    local ip=${BASH_REMATCH[1]} p=${BASH_REMATCH[2]}
    valid_ipv4 "$ip" && [ "$p" -ge 8 ] && [ "$p" -le 32 ] || return 1
    [ $(( $(ip2int "$ip") & $(prefix_mask "$p") )) -eq "$(ip2int "$ip")" ]
}
cidr_contains() { # <a.b.c.d/p (host bits may be set)> <ip>
    local m
    m=$(prefix_mask "${1#*/}")
    [ $(( $(ip2int "${1%/*}") & m )) -eq $(( $(ip2int "$2") & m )) ]
}
cidr_overlap() { # <cidr> <cidr>: one contains the other
    local pa=${1#*/} pb=${2#*/} m
    [ "$pa" -le "$pb" ] && m=$(prefix_mask "$pa") || m=$(prefix_mask "$pb")
    [ $(( $(ip2int "${1%/*}") & m )) -eq $(( $(ip2int "${2%/*}") & m )) ]
}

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
    TRANSPORT=$(pq_transport)
    return 0
}

# pq_transport -> "native" (the system's libldap and curl do post-quantum TLS: OpenSSL >= 3.5,
# libldap built against it) or "relay" (older systems: the static dari-node makes the API calls
# and, as dari-ldap-relay.service, carries nslcd's LDAP connections over PQ TLS).
# `transport = native|relay` in $CONF overrides the detection.
pq_transport() {
    local t ver lib
    t=$(conf_get transport auto)
    case "$t" in
        native | relay) printf '%s' "$t"; return 0 ;;
        auto) ;;
        *) log "invalid transport in $CONF (auto, native or relay); detecting" ;;
    esac
    ver=$(openssl version 2>/dev/null | awk '{print $2}')
    lib=$(ldconfig -p 2>/dev/null | awk '/libldap(-2\.[0-9]+)?\.so\.[0-9]+ / { print $NF; exit }')
    if [ -n "$ver" ] && dpkg --compare-versions "${ver%%[a-z-]*}" ge 3.5 \
            && [ -n "$lib" ] && ldd "$lib" 2>/dev/null | grep -q 'libssl\.so\.3'; then
        printf native
    else
        printf relay
    fi
}

# api <GET|POST> <path> [json body] -> response body on stdout
# The key is passed to curl on stdin (-K -), never on the command line or in the URL.
api() {
    local method=$1 path=$2 body=${3:-}
    if [ "$TRANSPORT" = relay ]; then
        # same api_url and key file; dari-node reads the body from stdin
        printf '%s' "$body" | "$DARI_NODE" api "$method" "$path"
        return
    fi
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

# node_config -> the node config from DARI; fails (and nothing may be torn down) when DARI is
# unreachable or the answer does not look like a node config
node_config() {
    local cfg
    cfg=$(api_json GET /node/config) || return 1
    jq -e '(.ldap_base_dn | type) == "string"' >/dev/null 2>&1 <<< "$cfg" \
        || { log "node config from DARI lacks ldap_base_dn; ignored"; return 1; }
    printf '%s' "$cfg"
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

# --- LDAP CA bundle -------------------------------------------------------------------------
# Pinning rule (2.2.0):
#  - The bundle in $LDAP_CA holds the CAs nslcd trusts: the central DARI LDAP CA and, once the
#    node's site has a satellite, the satellite replica's CA. Every certificate must be a CA
#    (basicConstraints CA:TRUE), at most $LDAP_CA_MAX of them.
#  - The trust anchor is the central CA, recorded by its SHA-256 fingerprint in $LDAP_CA_ANCHOR.
#    It is set on first install and on --repin-ca (the FIRST certificate of DARI's bundle, which
#    by API contract is the central CA). Upgrades from 2.1.x take the single CA pinned by 2.1.x.
#  - Afterwards a bundle announced by DARI replaces the pinned one automatically only if it still
#    contains the anchor; site CAs may thus be added, renewed or removed. A bundle without the
#    anchor (the central CA changed) is refused with a warning until the admin re-pins.

# ca_split <pem> <dir>: every certificate of the PEM text into <dir>/<n>.pem (normalised by
# openssl); prints the count; fails if a block is not a CA certificate or there are too many
ca_split() {
    local pem=$1 dir=$2 f n=0
    awk -v d="$dir" '/-----BEGIN CERTIFICATE-----/ { n++; f = sprintf("%s/raw.%d", d, n) }
        f { print > f } /-----END CERTIFICATE-----/ { if (f) close(f); f = "" }' <<< "$pem"
    while f="$dir/raw.$((n + 1))" && [ -e "$f" ]; do
        n=$((n + 1))
        [ "$n" -le "$LDAP_CA_MAX" ] || return 1
        openssl x509 -in "$f" -out "$dir/$n.pem" 2>/dev/null || return 1
        grep -q 'CA:TRUE' <<< "$(openssl x509 -in "$dir/$n.pem" -noout -ext basicConstraints 2>/dev/null)" || return 1
    done
    [ "$n" -ge 1 ] || return 1
    printf '%s' "$n"
}

ca_fp() { openssl x509 -in "$1" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2; }

# ca_sync <api pem bundle> <repin 0|1>: sets CA_CHANGED=1 when $LDAP_CA was rewritten.
# Fails only when there is no usable pinned CA at all.
ca_sync() {
    local api_ca=$1 repin=$2 dir n i anchor bundle="" found=0
    CA_CHANGED=0
    # 2.1.x pinned exactly one CA (the central one) and had no anchor file
    if [ -s "$LDAP_CA" ] && [ ! -s "$LDAP_CA_ANCHOR" ]; then
        anchor=$(ca_fp "$LDAP_CA")
        [ -n "$anchor" ] && write_if_changed "$LDAP_CA_ANCHOR" 644 "$anchor" && log "LDAP CA anchor recorded: $anchor"
    fi
    if [ -z "$api_ca" ]; then
        [ "$repin" = 1 ] && log "DARI announces no LDAP CA; nothing to re-pin"
        [ -s "$LDAP_CA" ] && return 0
        log "DARI announces no LDAP CA; nothing pinned yet"; return 1
    fi
    dir=$(mktemp -d)
    if ! n=$(ca_split "$api_ca" "$dir"); then
        rm -rf "$dir"
        log "ldap_ca_pem from DARI is not a bundle of 1-$LDAP_CA_MAX CA certificates; pinned CA unchanged"
        [ -s "$LDAP_CA" ]; return
    fi
    for ((i = 1; i <= n; i++)); do bundle+=$(cat "$dir/$i.pem")$'\n'; done
    bundle=${bundle%$'\n'}
    if [ ! -s "$LDAP_CA" ] || [ ! -s "$LDAP_CA_ANCHOR" ] || [ "$repin" = 1 ]; then
        anchor=$(ca_fp "$dir/1.pem")
        write_if_changed "$LDAP_CA" 644 "$bundle" && CA_CHANGED=1
        write_if_changed "$LDAP_CA_ANCHOR" 644 "$anchor" || true
        log "pinned LDAP CA bundle ($n certificate(s)), anchor (central CA) $anchor"
    else
        anchor=$(head -n 1 "$LDAP_CA_ANCHOR")
        for ((i = 1; i <= n; i++)); do [ "$(ca_fp "$dir/$i.pem")" = "$anchor" ] && found=1; done
        if [ "$found" = 1 ]; then
            if write_if_changed "$LDAP_CA" 644 "$bundle"; then
                CA_CHANGED=1
                log "LDAP CA bundle updated ($n certificate(s), central CA $anchor unchanged)"
            fi
        else
            log "warning: DARI announces an LDAP CA bundle without the pinned central CA $anchor; keeping the pinned bundle. Re-pin with 'dpkg-reconfigure $PKG' or '$0 --repin-ca'"
        fi
    fi
    rm -rf "$dir"
    return 0
}

# ldap_uris <node config json> -> validated ldaps:// URIs, one per line, in failover order:
# the local ldap_uri setting (space-separated list) if set, else DARI's ldap_uris (site replica
# first, then central), else DARI's ldap_uri, else ldaps://<API host>.
ldap_uris() {
    local cfg=$1 raw u list=() out=()
    raw=$(conf_get ldap_uri)
    if [ -n "$raw" ]; then
        read -r -a list <<< "$raw"
    else
        mapfile -t list < <(jq -r '(.ldap_uris // []) | if type == "array" then .[] | strings else empty end' <<< "$cfg")
        [ "${#list[@]}" -gt 0 ] || mapfile -t list < <(jq -r '.ldap_uri // empty | strings' <<< "$cfg")
        if [ "${#list[@]}" = 0 ]; then
            u=${API_URL#https://}; u=${u%%/*}; u=${u%%:*}
            list=("ldaps://$u")
        fi
    fi
    for raw in "${list[@]}"; do
        u=$(norm_ldap_uri "$raw") || { log "ignoring invalid LDAP URI (only ldaps://host[:port] is allowed)"; continue; }
        [[ " ${out[*]} " == *" $u "* ]] || out+=("$u")
    done
    [ "${#out[@]}" -gt 0 ] || return 1
    printf '%s\n' "${out[@]}"
}

# relay_spec <ldaps:// URIs> -> RELAY_SPEC: "<local port> <host> <port>" lines, local ports
# counted up from LDAP_RELAY_PORT in failover order (the URIs are validated by ldap_uris)
relay_spec() {
    local u hp host port p=$LDAP_RELAY_PORT
    RELAY_SPEC=""
    while read -r u; do
        [ -n "$u" ] || continue
        hp=${u#ldaps://}
        if [[ "$hp" == \[* ]]; then host=${hp%%]*}]; else host=${hp%%:*}; fi
        port=${hp#"$host"}; port=${port#:}; [ -n "$port" ] || port=636
        valid_port "$port" || return 1
        RELAY_SPEC+="$p $host $port"$'\n'
        p=$((p + 1))
    done <<< "$1"
    RELAY_SPEC=${RELAY_SPEC%$'\n'}
    [ -n "$RELAY_SPEC" ]
}

# relay_uris <ldaps:// URIs> -> the matching ldap://127.0.0.1:<local port> URIs
relay_uris() {
    local n=0 u
    while read -r u; do
        [ -n "$u" ] || continue
        printf 'ldap://127.0.0.1:%s\n' $((LDAP_RELAY_PORT + n))
        n=$((n + 1))
    done <<< "$1"
}

# relay_service <spec changed 0|1>: run dari-ldap-relay in relay mode (restarted when its
# servers or the pinned CA changed), stop it otherwise
relay_service() {
    if [ "$TRANSPORT" = relay ]; then
        systemctl enable dari-ldap-relay.service >/dev/null 2>&1 || true
        if [ "$1" = 1 ] || [ "$CA_CHANGED" = 1 ] || ! systemctl is-active --quiet dari-ldap-relay.service; then
            systemctl restart dari-ldap-relay.service 2>/dev/null || log "could not start dari-ldap-relay"
        fi
    elif [ -e "$LDAP_RELAY_SPEC" ]; then
        systemctl disable --now dari-ldap-relay.service >/dev/null 2>&1 || true
        rm -f "$LDAP_RELAY_SPEC"
        log "post-quantum TLS available natively: dari-ldap-relay stopped"
    fi
}

# ldap_sync <node config json> <repin 0|1> <rotate 0|1>
# PQ-only LDAPS, pinned CA bundle, per-node bind DN + password, replica/central failover.
# Fails (leaving the current nslcd configuration in place) on invalid data from DARI.
ldap_sync() {
    local cfg=$1 repin_ca=$2 rotate=$3 base_dn cred bind_dn bind_pw nslcd uris u nslcd_uris tls relay_changed=0
    base_dn=$(jq -r '.ldap_base_dn // empty' <<< "$cfg")
    valid_dn "$base_dn" || { log "invalid ldap_base_dn from DARI; LDAP configuration unchanged"; return 1; }
    uris=$(ldap_uris "$cfg") || { log "no valid LDAP URI; LDAP configuration unchanged"; return 1; }
    ca_sync "$(jq -r '.ldap_ca_pem // empty' <<< "$cfg")" "$repin_ca" || return 1

    # Per-node service account (password delivered once, stored 0600)
    if [ ! -s "$LDAP_BIND" ] || [ "$rotate" = 1 ]; then
        if ! cred=$(api_json POST /node/ldap-credential '{}'); then
            log "could not obtain the LDAP credential"
            [ -s "$LDAP_BIND" ] || return 1
        else
            bind_dn=$(jq -r '.bind_dn // empty' <<< "$cred")
            bind_pw=$(jq -r '.password // empty' <<< "$cred")
            if ! valid_dn "$bind_dn" || [[ "$bind_dn" != *",ou=nodes,$base_dn" ]] || ! [[ "$bind_pw" =~ ^[!-~]{16,256}$ ]]; then
                log "invalid LDAP credential from DARI"
                [ -s "$LDAP_BIND" ] || return 1
            else
                (umask 077 && printf '%s\n%s\n' "$bind_dn" "$bind_pw" > "$LDAP_BIND.tmp" && mv "$LDAP_BIND.tmp" "$LDAP_BIND")
                log "stored LDAP credential for $bind_dn"
            fi
        fi
    fi
    chmod 600 "$LDAP_BIND"

    # LDAPS client certificate (mutual TLS): the key is generated on this node and never leaves
    # it; DARI signs a short-lived certificate, renewed here well before it expires
    local cert_state cert_changed=0
    if cert_state=$("$DARI_NODE" client-cert); then
        if [ "$cert_state" = changed ]; then
            cert_changed=1
            log "LDAP client certificate renewed"
        fi
    else
        log "could not renew the LDAP client certificate"
    fi
    bind_dn=$(sed -n 1p "$LDAP_BIND")
    bind_pw=$(sed -n 2p "$LDAP_BIND")

    if [ "$TRANSPORT" = relay ]; then
        relay_spec "$uris" || return 1
        nslcd_uris=$(relay_uris "$uris")
        write_if_changed "$LDAP_RELAY_SPEC" 644 "$(printf '# managed by %s: LDAP servers of dari-ldap-relay.service (local port, host, port)\n%s' "$PKG" "$RELAY_SPEC")" && relay_changed=1
        tls="# this system's TLS stack cannot do post-quantum TLS: nslcd reaches the LDAP servers through
# dari-ldap-relay (127.0.0.1 only), which uses TLS 1.3 with ML-KEM and the pinned CA bundle
ssl off"
    else
        nslcd_uris=$uris
        tls="# post-quantum LDAPS only (the servers offer ML-KEM key exchange and ML-DSA-65 certificates);
# the CA bundle is pinned (central CA + site replica CA)
ssl on
tls_reqcert demand
tls_cacertfile $LDAP_CA"
        if [ -s "$CLIENT_CERT" ] && [ -s "$CLIENT_KEY" ]; then
            tls+="
# this node's client certificate (mutual TLS; renewed by $PKG)
tls_cert $CLIENT_CERT
tls_key $CLIENT_KEY"
        fi
    fi

    nslcd="# managed by $PKG (regenerated every minute; edit $CONF)
uid nslcd
gid nslcd

# tried in order: this site's LDAP replica (satellite) first, then the central DARI LDAP
"
    while read -r u; do nslcd+="uri $u
"; done <<< "$nslcd_uris"
    nslcd+="bind_timelimit 5
base $base_dn
base passwd ou=users,$base_dn
base shadow ou=users,$base_dn
base group ou=groups,$base_dn
binddn $bind_dn
bindpw $bind_pw

$tls

# DARI accounts start at uid/gid 70000; lower ids stay local
nss_min_uid 70000
filter passwd (objectClass=posixAccount)
filter group (&(objectClass=posixGroup)(gidNumber>=70000))
pagesize 500
# deactivated (ppolicy-locked) accounts cannot log in
pam_authc_ppolicy yes"
    # storage role: every DARI user is visible here; only the server's access groups may log in
    # (DARI sends their members; none = no DARI login). Local accounts are not affected.
    if [ "$(jq -r '.login_users | type' <<< "$cfg" 2>/dev/null)" = array ]; then
        local lu authz=""
        while read -r lu; do
            [ -n "$lu" ] || continue
            valid_username "$lu" || { log "login_users: invalid user name skipped"; continue; }
            authz+="(uid=$lu)"
        done < <(jq -r '.login_users[]? | strings' <<< "$cfg")
        if [ -n "$authz" ]; then
            authz="(&(objectClass=posixAccount)(uid=\$username)(|$authz))"
        else
            authz="(&(objectClass=posixAccount)(uid=\$username)(!(objectClass=posixAccount)))"
        fi
        nslcd+="
# only the access groups of this server may log in (set in DARI)
pam_authz_search $authz"
    fi
    relay_service "$relay_changed"
    if write_if_changed "$NSLCD_CONF" 600 "$nslcd"; then
        chown root:root "$NSLCD_CONF"
        systemctl restart nslcd 2>/dev/null || true
        log "nslcd configuration updated (${uris//$'\n'/ })"
    elif [ "$CA_CHANGED" = 1 ] || { [ "$cert_changed" = 1 ] && [ "$TRANSPORT" != relay ]; }; then
        # nslcd reads its certificates at start (the relay picks a renewed one up by itself)
        systemctl restart nslcd 2>/dev/null || true
    fi
    return 0
}

# login_upload: send the session openings recorded by the PAM hook (login-event) to DARI, in
# batches; a file is deleted once DARI has stored it. The backlog is capped.
login_upload() {
    [ -d "$LOGIN_SPOOL" ] || return 0
    local files body n
    n=$(find "$LOGIN_SPOOL" -maxdepth 1 -type f -name '*.ev' | wc -l)
    if [ "$n" -gt 5000 ]; then
        find "$LOGIN_SPOOL" -maxdepth 1 -type f -name '*.ev' | sort | head -n $((n - 5000)) | xargs -r rm -f
        log "login records: backlog over 5000, the oldest were dropped"
    fi
    for _ in 1 2 3 4 5; do
        mapfile -t files < <(find "$LOGIN_SPOOL" -maxdepth 1 -type f -name '*.ev' | sort | head -n 200)
        [ "${#files[@]}" -gt 0 ] || return 0
        body=$(cat -- "${files[@]}" 2>/dev/null | jq -c -s '{events: [.[] | objects]}' 2>/dev/null) || {
            # a damaged record must not block the queue
            for f in "${files[@]}"; do jq -e . "$f" >/dev/null 2>&1 || rm -f -- "$f"; done
            continue
        }
        api_json POST /node/logins "$body" >/dev/null || { log "could not send login records"; return 1; }
        rm -f -- "${files[@]}"
    done
}

# --- static routes to the other sites (via this building's satellite) -----------------------
# routes_from_config <node config json> -> "subnet via" lines (shape-checked; validated again
# by routes_sync)
routes_from_config() {
    jq -r '(.routes // []) | if type == "array" then .[] else empty end
        | select(type == "object" and (.subnet | type) == "string" and (.via | type) == "string"
                 and (.subnet | test("^[0-9./]{9,18}$")) and (.via | test("^[0-9.]{7,15}$")))
        | "\(.subnet) \(.via)"' <<< "$1"
}

# routes_sync <"subnet via" lines>: install each route with `ip route replace ... proto 222` and
# delete DARI routes (proto 222) that are no longer listed. Never touches other routes: skips a
# subnet that overlaps a directly connected network or already has a non-DARI route, and a
# gateway that is not on a directly connected network.
routes_sync() {
    local lines=$1 subnet via net ok conflict dst
    local -a nets=()
    local -A want=()
    mapfile -t nets < <(ip -o -4 addr show scope global 2>/dev/null | awk '$4 ~ /\// { print $4 }')
    while read -r subnet via; do
        [ -n "$subnet" ] || continue
        if ! valid_cidr4 "$subnet" || ! valid_ipv4 "$via"; then
            log "route: skipping invalid entry from DARI"; continue
        fi
        [ -z "${want[$subnet]:-}" ] || { log "route $subnet: duplicate, skipped"; continue; }
        # shellcheck disable=SC2034  # read below as ${want[$dst]}
        want[$subnet]=$via
        ok=0 conflict=0
        for net in "${nets[@]}"; do
            valid_ipv4 "${net%/*}" && [[ "${net#*/}" =~ ^[0-9]{1,2}$ ]] && [ "${net#*/}" -le 32 ] || continue
            cidr_overlap "$net" "$subnet" && conflict=1
            [ "$via" != "${net%/*}" ] && cidr_contains "$net" "$via" && ok=1
        done
        if [ "$conflict" = 1 ]; then
            log "route $subnet: overlaps a directly connected network of this node, skipped"; continue
        fi
        if [ "$ok" = 0 ]; then
            log "route $subnet via $via: gateway is not on a directly connected network, skipped"; continue
        fi
        # routes for exactly this prefix that do not carry DARI's protocol number
        if [ "$(grep -c . <<< "$(ip -4 route show exact "$subnet" table main 2>/dev/null)")" -gt \
             "$(grep -c . <<< "$(ip -4 route show exact "$subnet" table main proto "$ROUTE_PROTO" 2>/dev/null)")" ]; then
            log "route $subnet: a route not managed by DARI exists, skipped"; continue
        fi
        if [ "$(ip -4 route show exact "$subnet" table main proto "$ROUTE_PROTO" 2>/dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "via") print $(i + 1) }')" != "$via" ]; then
            if ip -4 route replace "$subnet" via "$via" proto "$ROUTE_PROTO" table main 2>/dev/null; then
                log "route $subnet via $via installed"
            else
                log "route $subnet via $via: ip route replace failed"
            fi
        fi
    done <<< "$lines"
    while read -r dst _; do
        [ -n "$dst" ] || continue
        valid_cidr4 "$dst" || { valid_ipv4 "$dst" && dst="$dst/32"; } || continue
        [ -n "${want[$dst]:-}" ] && continue
        ip -4 route del "$dst" proto "$ROUTE_PROTO" table main 2>/dev/null && log "route $dst removed (no longer announced by DARI)"
    done <<< "$(ip -4 route show table main proto "$ROUTE_PROTO" 2>/dev/null)"
    return 0
}

# routes_apply <node config json | "">: with a config, apply its routes and remember them as the
# last good list; without one (DARI unreachable), re-apply the last good list (e.g. after a
# reboot during a partition): an unreachable DARI never removes a route.
routes_apply() {
    local lines
    if [ -n "$1" ]; then
        lines=$(routes_from_config "$1")
        mkdir -p "$STATE_DIR"
        write_if_changed "$ROUTES_STATE" 644 "$lines" || true
    elif [ -f "$ROUTES_STATE" ]; then
        lines=$(cat "$ROUTES_STATE")
    else
        return 0
    fi
    routes_sync "$lines"
}

# nfs_address <address> -> the address to use for NFS (always the peer's nfs_ip, as sent by DARI)
nfs_address() { valid_ipv4 "$1" && printf '%s' "$1"; }

# Wake-on-LAN: keep magic-packet wake on for the physical ports behind the default route and report
# them (DARI wakes this machine through a live node on the same network; WoL must be on in the BIOS).
wol_sync() {
    local dev cidr p l sup cur mac body wol=false stamp=/var/lib/dari/nic.json
    local queue=() phys=() macs=()
    dev=$(ip -o -4 route show default 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit }}')
    [ -n "$dev" ] && [ -e "/sys/class/net/$dev" ] || return 0
    cidr=$(ip -o -4 addr show dev "$dev" scope global 2>/dev/null | awk '{print $4; exit}')
    [ -n "$cidr" ] || return 0
    # bridges, bonds and VLANs down to the physical ports
    queue=("$dev")
    local n=0
    while [ ${#queue[@]} -gt 0 ] && [ $n -lt 32 ]; do
        p=${queue[0]}; queue=("${queue[@]:1}"); n=$((n + 1))
        if [ -e "/sys/class/net/$p/device" ]; then phys+=("$p"); continue; fi
        for l in /sys/class/net/"$p"/lower_*; do
            [ -e "$l" ] && queue+=("${l##*/lower_}")
        done
    done
    for p in "${phys[@]}"; do
        if command -v ethtool >/dev/null 2>&1; then
            sup=$(ethtool "$p" 2>/dev/null | sed -n 's/^[[:space:]]*Supports Wake-on:[[:space:]]*//p')
            if [[ "$sup" == *g* ]]; then
                cur=$(ethtool "$p" 2>/dev/null | sed -n 's/^[[:space:]]*Wake-on:[[:space:]]*//p')
                [[ "$cur" == *g* ]] || ethtool -s "$p" wol g 2>/dev/null || true
                cur=$(ethtool "$p" 2>/dev/null | sed -n 's/^[[:space:]]*Wake-on:[[:space:]]*//p')
                [[ "$cur" == *g* ]] && wol=true
            fi
            mac=$(ethtool -P "$p" 2>/dev/null | sed -n 's/^Permanent address:[[:space:]]*//p')
        else
            mac=""
        fi
        [[ "$mac" =~ ^[0-9a-fA-F:]{17}$ && "$mac" != 00:00:00:00:00:00 ]] || mac=$(cat "/sys/class/net/$p/address" 2>/dev/null || true)
        [ -n "$mac" ] && macs+=("$mac")
    done
    [ ${#macs[@]} -gt 0 ] || macs=("$(cat "/sys/class/net/$dev/address" 2>/dev/null || true)")
    body=$(jq -nc --arg dev "$dev" --arg cidr "$cidr" --argjson wol "$wol" '{dev: $dev, cidr: $cidr, wol: $wol, macs: $ARGS.positional}' --args "${macs[@]}") || return 0
    # report on change, and hourly
    if [ "$(cat "$stamp" 2>/dev/null || true)" != "$body" ] || [ -n "$(find "$stamp" -mmin +60 2>/dev/null)" ]; then
        if api_json POST /node/nic "$body" >/dev/null; then
            mkdir -p /var/lib/dari && printf '%s' "$body" > "$stamp"
        fi
    fi
}
