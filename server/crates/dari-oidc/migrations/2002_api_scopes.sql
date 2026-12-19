-- API scopes: permissions of other applications ("resource servers"), managed by administrators.
-- A token granted an API scope is a short-lived signed JWT for that API (RFC 9068).

CREATE TABLE oauth_scopes (
    id             bigserial PRIMARY KEY,
    scope          text NOT NULL UNIQUE,                   -- as requested by clients, e.g. wiki.edit
    name           text NOT NULL,                          -- shown on the consent page
    audience       text NOT NULL,                          -- resource URI of the API (RFC 8707), the token's aud
    allowed_groups bigint[],                               -- linux_groups.id; NULL = no restriction
    created_at     timestamptz NOT NULL DEFAULT now()
);

-- oauth_scopes.id a client may request
ALTER TABLE oauth_clients ADD COLUMN api_scopes bigint[] NOT NULL DEFAULT '{}';

-- resource URI of an API access token; NULL = opaque token for DARI itself
ALTER TABLE oauth_tokens ADD COLUMN audience text;
