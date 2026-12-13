-- Phase 4: site satellites. Every building runs one satellite (LDAP replica + site-to-site
-- WireGuard router); nodes no longer run WireGuard themselves.

ALTER TABLE sites
    -- bearer key of the satellite (`dari site`), SHA-256 like the server API keys
    ADD COLUMN api_key_hash        bytea UNIQUE NULL,
    ADD COLUMN wg_public_key       text NULL,
    -- overlay address (/32 from WG_SUBNET, derived from the site id)
    ADD COLUMN wg_address          inet UNIQUE NULL,
    -- public host:port of the satellite's WireGuard: set by an admin (wins) or registered by the satellite
    ADD COLUMN endpoint            text NULL,
    ADD COLUMN registered_endpoint text NULL,
    -- the satellite's own address on the site network (LDAP replica + gateway for the other sites)
    ADD COLUMN satellite_ip        inet NULL,
    -- CA of the replica's LDAPS certificate (nodes trust it next to the central CA)
    ADD COLUMN ldap_ca_pem         text NULL,
    -- replication password of cn=site-<id>,ou=sites (encrypted); NULL = issue a new one on the next config fetch
    ADD COLUMN ldap_password_enc   bytea NULL,
    ADD COLUMN last_seen           timestamptz NULL,
    ADD COLUMN replica_csn         text NULL,
    ADD COLUMN tunnel              jsonb NULL;

-- WireGuard pre-shared keys between satellites (encrypted with the secretbox key)
CREATE TABLE site_psks (
    site_a  bigint NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    site_b  bigint NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    psk_enc bytea NOT NULL,
    PRIMARY KEY (site_a, site_b),
    CHECK (site_a < site_b)
);

-- node-level WireGuard is gone
DROP TABLE wg_psks;
ALTER TABLE servers DROP COLUMN wg_public_key, DROP COLUMN wg_address;
