#!/bin/bash
# pam_exec helper (runs as root in the auth-pam plugin's privileged process): verify a VPN user's
# LDAP password with a simple bind as that user over the ldapi socket. ppolicy applies (failed
# binds count towards the lockout, deactivated accounts are locked).
# PAM_USER comes from the environment, the password from stdin (expose_authtok, NUL-terminated).
set -u
PATH=/usr/sbin:/usr/bin:/sbin:/bin
CONF=/etc/openvpn/ldap-auth.conf
LDAP_URI="ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi"

user=${PAM_USER:-}
[[ "$user" =~ ^[a-z][a-z0-9]{0,30}$ ]] || exit 1

pw=""
IFS= read -r -d '' pw || true
[ -n "$pw" ] || exit 1

base=$(sed -n 's/^LDAP_BASE_DN=//p' "$CONF" 2>/dev/null)
[ -n "$base" ] || exit 1

ldapwhoami -x -o nettimeout=10 -H "$LDAP_URI" -D "cn=$user,ou=users,$base" \
    -y <(printf '%s' "$pw") >/dev/null 2>&1
