-- Identity plugin (docs/identity-plugin.md): an institution's own service confirms a student /
-- staff number and its password at registration and returns who that is.

-- Verified affiliation of a user; one portal account per student / staff number.
CREATE TABLE user_affiliations (
    user_id     bigint PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    ext_id      text NOT NULL UNIQUE,
    department  text NOT NULL DEFAULT '',
    position    text NOT NULL DEFAULT '',
    status      text NOT NULL DEFAULT '',
    active      boolean NOT NULL,
    verified_at timestamptz NOT NULL DEFAULT now()
);

-- Lookup results waiting for the rest of the registration form (token hash -> result, 30 minutes).
CREATE TABLE identity_lookups (
    token_hash  bytea PRIMARY KEY,
    ext_id      text NOT NULL,
    name        text NOT NULL,
    department  text NOT NULL,
    position    text NOT NULL,
    status      text NOT NULL,
    active      boolean NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX identity_lookups_created ON identity_lookups (created_at);
