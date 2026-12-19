-- Clients that register themselves (RFC 7591), only for API scopes that allow it.
ALTER TABLE oauth_scopes ADD COLUMN self_registration boolean NOT NULL DEFAULT false;
ALTER TABLE oauth_clients ADD COLUMN self_registered boolean NOT NULL DEFAULT false;
