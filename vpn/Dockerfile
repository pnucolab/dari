FROM alpine:3

# OpenVPN 2.7 / OpenSSL 3.5 (ML-KEM, ML-DSA), PAM (LDAP bind + Google Authenticator OTP),
# iptables + ipset for the per-user forwarding policy, su-exec for the log filters (nobody). No Python.
RUN apk upgrade --no-cache \
    && apk add --no-cache bash openssl openvpn openvpn-auth-pam google-authenticator linux-pam \
       openldap-clients iptables ipset bind-tools flock jq su-exec

WORKDIR /etc/openvpn

COPY server.conf /etc/openvpn/server.conf
COPY pam.d/openvpn /etc/pam.d/openvpn
COPY --chmod=755 scripts /etc/openvpn/scripts

CMD ["bash", "/etc/openvpn/scripts/start.sh"]
