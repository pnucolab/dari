-- An API (resource server) is connected before tokens are issued for its scopes:
--   bearer: the API's operator sets a random secret there; an administrator enters it here, and
--           DARI presents it once to the API (POST <origin>/.well-known/oauth-issuer-link).
--           The secret is not kept.
--   oauth2: DARI issues the API a client id and secret (kept as a hash); the API checks tokens at
--           the introspection endpoint with them. Connected at its first authenticated call.
ALTER TABLE oauth_scopes ADD COLUMN IF NOT EXISTS link_mode text NOT NULL DEFAULT 'bearer'
    CHECK (link_mode IN ('bearer', 'oauth2'));
ALTER TABLE oauth_scopes ADD COLUMN IF NOT EXISTS linked_at timestamptz NULL;
ALTER TABLE oauth_scopes ADD COLUMN IF NOT EXISTS resource_client_id text NULL UNIQUE;
ALTER TABLE oauth_scopes ADD COLUMN IF NOT EXISTS resource_secret_hash bytea NULL;
