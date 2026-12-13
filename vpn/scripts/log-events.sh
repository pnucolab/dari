#!/bin/bash
# shellcheck source-path=SCRIPTDIR
# Log filter for one OpenVPN server (runs as nobody, started by start.sh as
#   openvpn ... 2>&1 | su-exec nobody:nogroup log-events.sh <udp|tcp>):
# passes every line through unchanged (docker logs) and records failed logins as auth_fail events
# in the spool for dari's access log (scripts/events.sh). A failed login (wrong LDAP password,
# wrong OTP, unknown user) shows up as
#   [<time> ]udp4:<ip>:<port> TLS Auth Error: Auth Username/Password verification failed for peer
# preceded by the auth-pam plugin's
#   [<time> ]PLUGIN AUTH-PAM: BACKGROUND: user '<name>' failed to authenticate: <PAM error>
# The plugin authenticates synchronously (OpenVPN waits for its answer), so the last plugin
# failure line belongs to the next "verification failed" line of the same server.
# Session-token failures (expired tokens are normal) and rejections by client-connect.sh (which
# records those itself) are not counted here.
set -u
PATH=/usr/sbin:/usr/bin:/sbin:/bin
# shellcheck source=events.sh
. /etc/openvpn/scripts/events.sh

proto=${1:-}

# peer_ip <[name/][proto:]ip:port> -> REPLY; OpenVPN 2.7 prefixes are e.g. "udp4:192.0.2.1:5000",
# "tcp4-server:192.0.2.1:5000", "alice/udp6:[2001:db8::1]:5000" (older: "192.0.2.1:5000")
peer_ip() {
    local peer=${1##*/}
    peer=${peer#\[AF_INET\]}
    peer=${peer#\[AF_INET6\]}
    [[ "$peer" =~ ^(udp|tcp)[0-9a-z-]*:(.+)$ ]] && peer=${BASH_REMATCH[2]}
    if [[ "$peer" =~ ^\[([0-9A-Fa-f:.]+)\]:[0-9]+$ ]]; then
        peer=${BASH_REMATCH[1]}
    elif [[ "$peer" =~ ^(.+):[0-9]+$ ]]; then
        peer=${BASH_REMATCH[1]}
    fi
    norm_ip "$peer"
}

fail_re="([^[:space:]]+) TLS Auth Error: (Auth Username/Password verification failed for peer|peer provided a blank username)"
pam_re="AUTH-PAM: BACKGROUND: user '(.*)' failed to authenticate"
ok_re="PLUGIN_AUTH_USER_PASS_VERIFY status=0"

pam_user=""
while IFS= read -r line || [ -n "$line" ]; do
    printf '%s\n' "$line"
    if [[ "$line" =~ $pam_re ]]; then
        pam_user=${BASH_REMATCH[1]}
    elif [[ "$line" =~ $fail_re ]]; then
        peer_ip "${BASH_REMATCH[1]}"
        vpn_event auth_fail "$pam_user" "$REPLY" - "$proto"
        pam_user=""
    elif [[ "$line" =~ $ok_re ]]; then
        pam_user=""
    fi
done
