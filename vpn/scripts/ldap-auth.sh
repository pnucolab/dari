#!/bin/bash
# pam_exec helper (runs as root in the auth-pam plugin's privileged process): verify a VPN user's
# LDAP password with a simple bind as that user over the ldapi socket. ppolicy applies (failed
# binds count towards the lockout, deactivated accounts are locked).
# Regular users are cn=<user>,ou=users; guests (guestN, no Linux account) are cn=<user>,ou=guests.
# Every name is tried in ou=users first and, if that bind fails with invalid credentials (49, also
# returned for unknown DNs) or no such object (32), in ou=guests: the same steps for every name.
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

try_bind() {
    ldapwhoami -x -o nettimeout=10 -H "$LDAP_URI" -D "cn=$user,ou=$1,$base" \
        -y <(printf '%s' "$pw") >/dev/null 2>&1
}

rc=0
try_bind users || rc=$?
case $rc in
    0) exit 0 ;;
    32 | 49) try_bind guests && exit 0 ;;
esac
exit 1
