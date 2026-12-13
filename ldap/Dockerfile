FROM alpine:3

# slapd 2.6 with OpenSSL 3.5: ML-DSA-65 certificates and ML-KEM hybrid key exchange,
# argon2 password hashes ({ARGON2}), the ppolicy overlay (lockout, deactivation) and syncprov (site
# satellites replicate with syncrepl; the same image runs as their replica with LDAP_ROLE=consumer)
RUN apk upgrade --no-cache \
    && apk add --no-cache bash openssl gettext-envsubst \
       openldap openldap-back-mdb openldap-clients \
       openldap-overlay-ppolicy openldap-overlay-syncprov openldap-passwd-argon2 \
    && rm -rf /etc/openldap/slapd.d/* /var/lib/openldap/openldap-data/*

COPY bootstrap /etc/openldap/bootstrap
COPY start.sh /start.sh

EXPOSE 636

HEALTHCHECK --interval=10s --timeout=5s --start-period=60s --retries=6 \
    CMD ldapwhoami -Q -Y EXTERNAL -H ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi >/dev/null || exit 1

CMD ["bash", "/start.sh"]
