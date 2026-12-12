#!/bin/bash
# shellcheck disable=SC2016  # envsubst variable lists are single-quoted on purpose
# OpenLDAP for DARI (post-quantum only).
#  1. TLS: ML-DSA-65 CA (10 years) + server certificate (825 days, renewed LDAP_CERT_RENEW_DAYS
#     before expiry). A classical (EC/RSA) CA from an older DARI version is backed up and replaced.
#  2. First start: builds cn=config and the base entry.
#  3. Every start: brings cn=config and the tree up to date (idempotent, also upgrades existing
#     installs in place): argon2 + ppolicy modules, {ARGON2} hashing, PQ-only TLS 1.3, peercred
#     ACLs for root (uid 0) and dari (uid 10001), size limits, ppolicy overlay, ou=users/guests/
#     groups/nodes/policies and the default password policy. This runs against a private ldapi socket so
#     nobody can connect before the directory is upgraded.
#  4. Runs slapd in the foreground: LDAPS on 636 and ldapi in the shared ldap_run volume.
set -euo pipefail

LDAP_BASE_DN=${LDAP_BASE_DN:-dc=${LDAP_DOMAIN//./,dc=}}
LDAP_ORGANISATION=${LDAP_ORGANISATION:-$LDAP_DOMAIN}
LDAP_TLS_VERIFY_CLIENT=${LDAP_TLS_VERIFY_CLIENT:-try}
RENEW_DAYS=${LDAP_CERT_RENEW_DAYS:-60}
CERTS=/etc/openldap/certs
CONFIG=/etc/openldap/slapd.d
DATA=/var/lib/openldap/openldap-data
BOOT=/etc/openldap/bootstrap
RUN_DIR=/var/lib/openldap/run                   # shared with dari, agent and vpn (ldap_run volume)
PUBLIC_URI="ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi"
SETUP_URI="ldapi://%2Frun%2Fopenldap%2Fsetup.sock"
PEER_ROOT="gidNumber=0+uidNumber=0,cn=peercred,cn=external,cn=auth"
PEER_DARI="gidNumber=10001+uidNumber=10001,cn=peercred,cn=external,cn=auth"
TLS_GROUPS="X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024"

log() { echo "ldap: $*"; }

# --- 1. TLS ----------------------------------------------------------------------------------
is_mldsa() { grep -q 'Public Key Algorithm: ML-DSA-65' <<< "$(openssl x509 -in "$1" -noout -text 2>/dev/null)"; }

cert_matches_host() {
    local out
    if [[ "$SITE_DOMAIN" =~ ^[0-9.]+$ || "$SITE_DOMAIN" == *:* ]]; then
        out=$(openssl x509 -in "$1" -noout -checkip "$SITE_DOMAIN" 2>/dev/null)
    else
        out=$(openssl x509 -in "$1" -noout -checkhost "$SITE_DOMAIN" 2>/dev/null)
    fi
    [[ "$out" == *"does match"* ]]
}

setup_tls() {
    local new_ca=0 tmp san
    mkdir -p "$CERTS"
    tmp=$(mktemp -d)
    if [ -f "$CERTS/ca.crt" ] && ! is_mldsa "$CERTS/ca.crt"; then
        local backup
        backup="$CERTS/backup-classical-$(date +%Y%m%d%H%M%S)"
        log "replacing the classical LDAP CA with ML-DSA-65 (old files kept in $backup)"
        mkdir -p "$backup"
        find "$CERTS" -maxdepth 1 -type f -exec cp -p {} "$backup/" \;
        chmod 700 "$backup"
        rm -f "$CERTS/ca.key" "$CERTS/ca.srl" "$CERTS/ldap.key" "$CERTS/ldap.crt"
    fi
    if [ ! -f "$CERTS/ca.key" ] || [ ! -f "$CERTS/ca.crt" ] || ! is_mldsa "$CERTS/ca.crt"; then
        log "generating ML-DSA-65 LDAP CA"
        openssl req -x509 -newkey ML-DSA-65 -nodes -days 3650 -subj "/CN=DARI LDAP CA" \
            -addext "basicConstraints=critical,CA:TRUE" \
            -addext "keyUsage=critical,keyCertSign,cRLSign" \
            -keyout "$tmp/ca.key" -out "$tmp/ca.crt" 2>/dev/null
        install -m 600 "$tmp/ca.key" "$CERTS/ca.key"
        # overwrite in place: dari bind-mounts this single file read-only (inode must stay)
        cat "$tmp/ca.crt" > "$CERTS/ca.crt"
        rm -f "$CERTS/ca.srl"
        new_ca=1
    fi
    if [ "$new_ca" = 1 ] || [ ! -f "$CERTS/ldap.crt" ] || [ ! -f "$CERTS/ldap.key" ] \
        || ! is_mldsa "$CERTS/ldap.crt" \
        || ! openssl verify -CAfile "$CERTS/ca.crt" "$CERTS/ldap.crt" >/dev/null 2>&1 \
        || ! openssl x509 -checkend $((RENEW_DAYS * 86400)) -noout -in "$CERTS/ldap.crt" >/dev/null \
        || ! cert_matches_host "$CERTS/ldap.crt"; then
        log "issuing ML-DSA-65 LDAP server certificate for $SITE_DOMAIN"
        san="DNS:ldap,DNS:localhost"
        if [[ "$SITE_DOMAIN" =~ ^[0-9.]+$ || "$SITE_DOMAIN" == *:* ]]; then
            san="$san,IP:$SITE_DOMAIN"
        else
            san="$san,DNS:$SITE_DOMAIN"
        fi
        openssl req -new -newkey ML-DSA-65 -nodes -subj "/CN=${SITE_DOMAIN}" \
            -keyout "$tmp/ldap.key" -out "$tmp/ldap.csr" 2>/dev/null
        printf 'basicConstraints=critical,CA:FALSE\nsubjectAltName=%s\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature\n' \
            "$san" > "$tmp/ext"
        openssl x509 -req -in "$tmp/ldap.csr" -CA "$CERTS/ca.crt" -CAkey "$CERTS/ca.key" \
            -CAcreateserial -CAserial "$CERTS/ca.srl" -days 825 -extfile "$tmp/ext" \
            -out "$tmp/ldap.crt" 2>/dev/null
        install -m 600 "$tmp/ldap.key" "$CERTS/ldap.key"
        install -m 644 "$tmp/ldap.crt" "$CERTS/ldap.crt"
    fi
    rm -rf "$tmp"
    chown ldap:ldap "$CERTS" "$CERTS"/ca.* "$CERTS"/ldap.*
    chmod 755 "$CERTS"
    chmod 600 "$CERTS/ca.key" "$CERTS/ldap.key"
    chmod 644 "$CERTS/ca.crt" "$CERTS/ldap.crt"
}

# --- 2. first start --------------------------------------------------------------------------
bootstrap() {
    log "bootstrapping LDAP for $LDAP_BASE_DN"
    local config
    export LDAP_BASE_DN LDAP_ORGANISATION LDAP_TLS_VERIFY_CLIENT
    LDAP_ADMIN_HASH=$(slappasswd -o module-load=argon2.so -h '{ARGON2}' -s "$LDAP_ADMIN_PASSWORD")
    LDAP_CONFIG_HASH=$(slappasswd -o module-load=argon2.so -h '{ARGON2}' -s "${LDAP_CONFIG_PASSWORD:-$LDAP_ADMIN_PASSWORD}")
    LDAP_DC=$(echo "$LDAP_BASE_DN" | sed -E 's/^dc=([^,]+).*/\1/')
    export LDAP_ADMIN_HASH LDAP_CONFIG_HASH LDAP_DC
    config=$(envsubst '${LDAP_BASE_DN} ${LDAP_TLS_VERIFY_CLIENT} ${LDAP_ADMIN_HASH} ${LDAP_CONFIG_HASH}' \
        < "$BOOT/config.ldif.in")
    {
        echo "$config" | sed '/^#SCHEMAS$/,$d'
        for s in core cosine nis inetorgperson; do echo; grep -v '^#' "/etc/openldap/schema/$s.ldif"; done
        echo
        echo "$config" | sed '1,/^#SCHEMAS$/d'
    } | slapadd -n0 -F "$CONFIG"
    envsubst '${LDAP_BASE_DN} ${LDAP_ORGANISATION} ${LDAP_DC}' < "$BOOT/base.ldif.in" \
        | slapadd -n1 -F "$CONFIG"
}

# --- 3. idempotent upgrade -------------------------------------------------------------------
lsearch() { # base scope filter attrs... (as root over the private socket, unwrapped LDIF)
    local base=$1 scope=$2 filter=$3; shift 3
    ldapsearch -LLL -Q -Y EXTERNAL -H "$SETUP_URI" -o ldif_wrap=no -b "$base" -s "$scope" "$filter" "$@"
}
lmodify() { ldapmodify -Q -Y EXTERNAL -H "$SETUP_URI" >/dev/null; }
ladd() { ldapadd -Q -Y EXTERNAL -H "$SETUP_URI" >/dev/null; }

# The config database must let root manage it over ldapi before anything else can be done
# online; older installs may lack that (or the dari uid), so fix it offline first.
ensure_config_acl() {
    local current
    current=$(slapcat -n0 -F "$CONFIG" -o ldif_wrap=no -a '(olcDatabase={0}config)' 2>/dev/null)
    if ! grep -q "^olcAccess: .*uidNumber=0,cn=peercred.* manage.*uidNumber=10001,cn=peercred.* manage" <<< "$current"; then
        log "granting peercred uid 0 and 10001 manage on cn=config"
        slapmodify -n0 -F "$CONFIG" >/dev/null <<EOF
dn: olcDatabase={0}config,cn=config
changetype: modify
replace: olcAccess
olcAccess: {0}to * by dn.exact=$PEER_ROOT manage by dn.exact=$PEER_DARI manage by * none
EOF
    fi
}

start_setup_slapd() {
    rm -f /run/openldap/setup.sock
    slapd -u ldap -g ldap -F "$CONFIG" -h "$SETUP_URI"
    for _ in $(seq 1 100); do
        ldapwhoami -Q -Y EXTERNAL -H "$SETUP_URI" >/dev/null 2>&1 && return 0
        sleep 0.2
    done
    log "error: setup slapd did not come up"
    exit 1
}

stop_setup_slapd() {
    local pid
    pid=$(cat /run/openldap/slapd.pid)
    kill -INT "$pid"
    for _ in $(seq 1 150); do
        kill -0 "$pid" 2>/dev/null || { rm -f /run/openldap/setup.sock; return 0; }
        sleep 0.2
    done
    log "error: setup slapd did not stop"
    exit 1
}

upgrade() {
    local mdb modules acl limits

    modules=$(lsearch "cn=module{0},cn=config" base "(objectClass=*)" olcModuleLoad)
    if ! grep -q 'ppolicy\.so' <<< "$modules"; then
        log "loading ppolicy module"
        printf 'dn: cn=module{0},cn=config\nchangetype: modify\nadd: olcModuleLoad\nolcModuleLoad: ppolicy.so\n' | lmodify
    fi
    if ! grep -q 'argon2\.so' <<< "$modules"; then
        log "loading argon2 module"
        printf 'dn: cn=module{0},cn=config\nchangetype: modify\nadd: olcModuleLoad\nolcModuleLoad: argon2.so m=19456 t=2 p=1\n' | lmodify
    fi

    lmodify <<EOF
dn: olcDatabase={-1}frontend,cn=config
changetype: modify
replace: olcPasswordHash
olcPasswordHash: {ARGON2}

dn: cn=config
changetype: modify
replace: olcTLSCACertificateFile
olcTLSCACertificateFile: $CERTS/ca.crt
-
replace: olcTLSCertificateFile
olcTLSCertificateFile: $CERTS/ldap.crt
-
replace: olcTLSCertificateKeyFile
olcTLSCertificateKeyFile: $CERTS/ldap.key
-
replace: olcTLSProtocolMin
olcTLSProtocolMin: 3.4
-
replace: olcTLSECName
olcTLSECName: $TLS_GROUPS
EOF

    mdb=$(lsearch "cn=config" one "(olcSuffix=$LDAP_BASE_DN)" dn | sed -n 's/^dn: //p')
    if [ -z "$mdb" ]; then
        log "error: no database with suffix $LDAP_BASE_DN in cn=config"
        exit 1
    fi

    # Rule {0} lets root (agent, healthcheck) and dari (uid 10001) manage the tree; dari
    # regenerates the remaining rules (per-node read access) itself.
    acl=$(lsearch "$mdb" base "(objectClass=*)" olcAccess)
    if ! grep -q "^olcAccess: {0}.*uidNumber=0,cn=peercred.* manage.*uidNumber=10001,cn=peercred.* manage" <<< "$acl"; then
        log "installing peercred manage rule {0} on $mdb"
        if grep -q '^olcAccess: {0}' <<< "$acl"; then
            printf 'dn: %s\nchangetype: modify\ndelete: olcAccess\nolcAccess: {0}\n' "$mdb" | lmodify
        fi
        if [ -z "$acl" ] || ! grep -q '^olcAccess:' <<< "$acl"; then
            lmodify <<EOF
dn: $mdb
changetype: modify
add: olcAccess
olcAccess: {0}to * by dn.exact=$PEER_ROOT manage by dn.exact=$PEER_DARI manage by * break
olcAccess: {1}to dn.subtree="ou=guests,$LDAP_BASE_DN" attrs=userPassword,shadowLastChange,pwdAccountLockedTime by anonymous auth by * none
olcAccess: {2}to attrs=userPassword,shadowLastChange by self =w by anonymous auth by * none
olcAccess: {3}to dn.base="$LDAP_BASE_DN" by users search by * none
olcAccess: {4}to * by * none
EOF
        else
            lmodify <<EOF
dn: $mdb
changetype: modify
add: olcAccess
olcAccess: {0}to * by dn.exact=$PEER_ROOT manage by dn.exact=$PEER_DARI manage by * break
EOF
        fi
    fi

    limits=$(lsearch "$mdb" base "(objectClass=*)" olcLimits)
    if ! grep -q "uidNumber=10001" <<< "$limits" || ! grep -q "ou=nodes" <<< "$limits"; then
        log "setting size limits for peercred and node identities"
        lmodify <<EOF
dn: $mdb
changetype: modify
replace: olcLimits
olcLimits: {0}dn.exact="$PEER_ROOT" size=unlimited time=unlimited
olcLimits: {1}dn.exact="$PEER_DARI" size=unlimited time=unlimited
olcLimits: {2}dn.onelevel="ou=nodes,$LDAP_BASE_DN" size=unlimited time=unlimited
EOF
    fi

    if [ -z "$(lsearch "$mdb" one "(objectClass=olcPPolicyConfig)" dn)" ]; then
        log "adding ppolicy overlay"
        ladd <<EOF
dn: olcOverlay=ppolicy,$mdb
objectClass: olcOverlayConfig
objectClass: olcPPolicyConfig
olcOverlay: ppolicy
olcPPolicyDefault: cn=default,ou=policies,$LDAP_BASE_DN
EOF
    fi

    # Directory structure: add every entry of structure.ldif that does not exist yet
    local entry dn rc
    export LDAP_BASE_DN
    while IFS= read -r -d $'\x1e' entry; do
        dn=$(sed -n 's/^dn: //p' <<< "$entry")
        [ -n "$dn" ] || continue
        rc=0
        lsearch "$dn" base "(objectClass=*)" dn >/dev/null 2>&1 || rc=$?
        if [ "$rc" = 32 ]; then
            log "adding $dn"
            printf '%s\n' "$entry" | ladd
        elif [ "$rc" != 0 ]; then
            log "error: lookup of $dn failed ($rc)"
            exit 1
        fi
    done < <(envsubst '${LDAP_BASE_DN}' < "$BOOT/structure.ldif.in" | awk 'BEGIN{RS=""; ORS="\x1e"} {print}')
}

# --- main ------------------------------------------------------------------------------------
: "${SITE_DOMAIN:?SITE_DOMAIN is required}"
setup_tls

mkdir -p "$CONFIG" "$DATA" /run/openldap "$RUN_DIR"
if [ -z "$(ls -A "$CONFIG")" ]; then
    : "${LDAP_ADMIN_PASSWORD:?LDAP_ADMIN_PASSWORD is required for the first start}"
    bootstrap
fi
chown -R ldap:ldap "$CONFIG" "$DATA" /run/openldap
chown ldap:ldap "$RUN_DIR"
chmod 755 "$RUN_DIR"            # dari (uid 10001) must reach the socket

ensure_config_acl
chown -R ldap:ldap "$CONFIG"
start_setup_slapd
upgrade
stop_setup_slapd

rm -f "$RUN_DIR/ldapi"
log "starting slapd (ldaps:// and $PUBLIC_URI)"
exec slapd -d stats -u ldap -g ldap -F "$CONFIG" -h "ldaps:/// $PUBLIC_URI"
