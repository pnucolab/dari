#!/bin/bash
# shellcheck disable=SC2016  # envsubst variable lists are single-quoted on purpose
# OpenLDAP for DARI (post-quantum only).
#  1. TLS: ML-DSA-65 CA (10 years) + server certificate (825 days, renewed LDAP_CERT_RENEW_DAYS
#     before expiry). A classical (EC/RSA) CA from an older DARI version is backed up and replaced.
#  2. First start: builds cn=config and the base entry. There is no admin password (no olcRootPW):
#     the directory is administered over ldapi only (peercred manage for root and dari).
#  3. Every start: brings cn=config and the tree up to date (idempotent, also upgrades existing
#     installs in place): argon2 + ppolicy modules, {ARGON2} hashing, PQ-only TLS 1.3, peercred
#     ACLs for root (uid 0) and dari (uid 10001), removal of the admin passwords (olcRootPW) of older
#     installs, size limits, ppolicy + syncprov overlays, ou=users/guests/
#     groups/nodes/policies/sites and the default password policy. This runs against a private ldapi socket so
#     nobody can connect before the directory is upgraded.
#  4. Runs slapd in the foreground: LDAPS on 636 and ldapi in the shared ldap_run volume.
#
# LDAP_ROLE=provider (default, the central DARI): also loads syncprov so the site satellites can
# replicate, and creates the tree (structure.ldif).
# LDAP_ROLE=consumer (a site satellite, site/compose.yml): read-only syncrepl replica. The database
# starts empty (no base entry, no OUs: everything arrives by replication); `dari site` writes the
# syncrepl directive (PQ-only LDAPS to central, central CA pinned) and the site's node ACLs over
# ldapi. Own ML-DSA-65 CA + certificate (SITE_DOMAIN = the satellite's site address). ppolicy runs
# locally (failures/lockouts are recorded on the replica, not forwarded); central locks replicate.
set -euo pipefail

# slapd allocates per-descriptor tables sized by RLIMIT_NOFILE: with Docker's default on some hosts
# (e.g. stock Debian, ~1e9 or "unlimited") it runs out of memory and crashes. Cap it before any
# slapd run (lowering a limit is always allowed); compose also sets ulimits.nofile.
nofile=$(ulimit -n)
if [ "$nofile" = unlimited ] || { [[ "$nofile" =~ ^[0-9]+$ ]] && [ "$nofile" -gt 65536 ]; }; then
    ulimit -n 65536
fi

LDAP_BASE_DN=${LDAP_BASE_DN:-dc=${LDAP_DOMAIN//./,dc=}}
LDAP_ROLE=${LDAP_ROLE:-provider}
case "$LDAP_ROLE" in provider|consumer) ;; *) echo "ldap: LDAP_ROLE must be provider or consumer" >&2; exit 1 ;; esac
LDAP_ORGANISATION=${LDAP_ORGANISATION:-$LDAP_DOMAIN}
# Client certificates (LDAPS only; dari/agent/vpn use ldapi): dari puts its node CA into
# olcTLSCACertificate and every registered server gets a short-lived certificate from it.
#   allow  (default) a presented certificate is checked, connections without one still work
#   demand           only registered servers can connect at all (no certificate: no TLS session)
#   never            certificates are not requested
# A site replica's syncrepl presents its own server certificate (another CA): keep "allow" or
# "never" while site replicas are in use.
LDAP_TLS_VERIFY_CLIENT=${LDAP_TLS_VERIFY_CLIENT:-allow}
case "$LDAP_TLS_VERIFY_CLIENT" in
    never|allow|try|demand) ;;
    *) echo "ldap: LDAP_TLS_VERIFY_CLIENT=$LDAP_TLS_VERIFY_CLIENT is not never|allow|try|demand; using allow" >&2
       LDAP_TLS_VERIFY_CLIENT=allow ;;
esac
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
    LDAP_DC=$(echo "$LDAP_BASE_DN" | sed -E 's/^dc=([^,]+).*/\1/')
    export LDAP_DC
    config=$(envsubst '${LDAP_BASE_DN} ${LDAP_TLS_VERIFY_CLIENT}' \
        < "$BOOT/config.ldif.in")
    {
        echo "$config" | sed '/^#SCHEMAS$/,$d'
        for s in core cosine nis inetorgperson; do echo; grep -v '^#' "/etc/openldap/schema/$s.ldif"; done
        echo
        echo "$config" | sed '1,/^#SCHEMAS$/d'
    } | slapadd -n0 -F "$CONFIG"
    # a replica starts empty: the base entry arrives by replication (with the provider's entryUUID)
    if [ "$LDAP_ROLE" = provider ]; then
        envsubst '${LDAP_BASE_DN} ${LDAP_ORGANISATION} ${LDAP_DC}' < "$BOOT/base.ldif.in" \
            | slapadd -n1 -F "$CONFIG"
    fi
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
    if [ "$LDAP_ROLE" = provider ] && ! grep -q 'syncprov\.so' <<< "$modules"; then
        log "loading syncprov module (site replicas)"
        printf 'dn: cn=module{0},cn=config\nchangetype: modify\nadd: olcModuleLoad\nolcModuleLoad: syncprov.so\n' | lmodify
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
-
replace: olcTLSVerifyClient
olcTLSVerifyClient: $LDAP_TLS_VERIFY_CLIENT
EOF

    mdb=$(lsearch "cn=config" one "(olcSuffix=$LDAP_BASE_DN)" dn | sed -n 's/^dn: //p')
    if [ -z "$mdb" ]; then
        log "error: no database with suffix $LDAP_BASE_DN in cn=config"
        exit 1
    fi

    # No default admin account (security review): the rootdn passwords that older versions set at
    # bootstrap (LDAP_ADMIN_PASSWORD) are deleted. The rootdns stay without a password (nobody can
    # bind as them; syncrepl on a replica writes as its rootdn internally); root and dari administer
    # cn=config and the tree over ldapi only, with the peercred manage rules {0}.
    local db
    for db in "olcDatabase={0}config,cn=config" "$mdb"; do
        if [ -n "$(lsearch "$db" base "(olcRootPW=*)" dn)" ]; then
            log "removing the admin password (olcRootPW) of $db"
            printf 'dn: %s\nchangetype: modify\ndelete: olcRootPW\n' "$db" | lmodify
        fi
    done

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
    if ! grep -q "uidNumber=10001" <<< "$limits" || ! grep -q "ou=nodes" <<< "$limits" \
        || ! grep -q "ou=sites" <<< "$limits"; then
        log "setting size limits for peercred, node and site identities"
        lmodify <<EOF
dn: $mdb
changetype: modify
replace: olcLimits
olcLimits: {0}dn.exact="$PEER_ROOT" size=unlimited time=unlimited
olcLimits: {1}dn.exact="$PEER_DARI" size=unlimited time=unlimited
olcLimits: {2}dn.onelevel="ou=nodes,$LDAP_BASE_DN" size=unlimited time=unlimited
olcLimits: {3}dn.onelevel="ou=sites,$LDAP_BASE_DN" size=unlimited time=unlimited
EOF
    fi

    # replication bookkeeping (provider and consumer)
    if ! grep -q '^olcDbIndex: entryCSN' <<< "$(lsearch "$mdb" base "(objectClass=*)" olcDbIndex)"; then
        log "indexing entryCSN, entryUUID"
        printf 'dn: %s\nchangetype: modify\nadd: olcDbIndex\nolcDbIndex: entryCSN eq\nolcDbIndex: entryUUID eq\n' "$mdb" | lmodify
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

    if [ "$LDAP_ROLE" = provider ] && [ -z "$(lsearch "$mdb" one "(objectClass=olcSyncProvConfig)" dn)" ]; then
        log "adding syncprov overlay (site replicas)"
        ladd <<EOF
dn: olcOverlay=syncprov,$mdb
objectClass: olcOverlayConfig
objectClass: olcSyncProvConfig
olcOverlay: syncprov
olcSpCheckpoint: 100 10
olcSpSessionlog: 10000
EOF
    fi

    # A replica gets its tree (and its password policy) by replication only.
    [ "$LDAP_ROLE" = provider ] || return 0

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
    bootstrap
fi
if [ -n "${LDAP_ADMIN_PASSWORD:-}${LDAP_CONFIG_PASSWORD:-}" ]; then
    log "warning: LDAP_ADMIN_PASSWORD is not used any more (there is no LDAP admin password; the" \
        "directory is administered over ldapi only): remove LDAP_ADMIN_PASSWORD from .env"
fi
chown -R ldap:ldap "$CONFIG" "$DATA" /run/openldap
# a replica's data (password hashes) is ldap-only on the satellite
if [ "$LDAP_ROLE" = consumer ]; then
    chmod 700 "$DATA" "$CONFIG"
fi
chown ldap:ldap "$RUN_DIR"
chmod 755 "$RUN_DIR"            # dari (uid 10001) must reach the socket

ensure_config_acl
chown -R ldap:ldap "$CONFIG"
start_setup_slapd
upgrade
stop_setup_slapd

rm -f "$RUN_DIR/ldapi"
log "starting slapd as $LDAP_ROLE (ldaps:// and $PUBLIC_URI)"
exec slapd -d stats -u ldap -g ldap -F "$CONFIG" -h "ldaps:/// $PUBLIC_URI"
