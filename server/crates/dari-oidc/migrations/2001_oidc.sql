-- OAuth2 / OpenID Connect provider schema (dari-oidc).
-- Depends on host tables users(id) and linux_groups(id) (host migrations 1000+ run first).
-- Version 2000 was an empty placeholder; the host runs this migrator with ignore_missing(true).

CREATE TABLE oauth_clients (
    id                        bigserial PRIMARY KEY,
    client_id                 text NOT NULL UNIQUE,
    secret_hash               bytea,                       -- SHA-256 of the secret; NULL for public clients
    name                      text NOT NULL,
    redirect_uris             text[] NOT NULL DEFAULT '{}',
    post_logout_redirect_uris text[] NOT NULL DEFAULT '{}',
    is_public                 boolean NOT NULL DEFAULT false,
    require_mfa               boolean NOT NULL DEFAULT false,
    skip_consent              boolean NOT NULL DEFAULT false,
    allowed_groups            bigint[],                    -- linux_groups.id; NULL = no restriction
    created_at                timestamptz NOT NULL DEFAULT now(),
    CHECK (is_public OR secret_hash IS NOT NULL)
);

CREATE TABLE oauth_codes (
    code_hash             bytea PRIMARY KEY,               -- SHA-256 of the code
    client_id             bigint NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
    user_id               bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    redirect_uri          text NOT NULL,
    scope                 text NOT NULL,
    nonce                 text,
    code_challenge        text NOT NULL,
    code_challenge_method text NOT NULL CHECK (code_challenge_method = 'S256'),
    auth_time             timestamptz NOT NULL,
    expires_at            timestamptz NOT NULL,
    used_at               timestamptz
);
CREATE INDEX oauth_codes_expires_idx ON oauth_codes (expires_at);

CREATE TABLE oauth_tokens (
    token_hash  bytea PRIMARY KEY,                         -- SHA-256 of the opaque token
    kind        text NOT NULL CHECK (kind IN ('access', 'refresh')),
    client_id   bigint NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
    user_id     bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    scope       text NOT NULL,
    auth_time   timestamptz NOT NULL,
    family      bytea NOT NULL,                            -- code_hash of the grant this token descends from
    parent_hash bytea,                                     -- refresh token this one was rotated from
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    revoked_at  timestamptz
);
CREATE INDEX oauth_tokens_family_idx ON oauth_tokens (family);
CREATE INDEX oauth_tokens_user_idx ON oauth_tokens (user_id);
CREATE INDEX oauth_tokens_expires_idx ON oauth_tokens (expires_at);

CREATE TABLE oauth_consents (
    user_id    bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    client_id  bigint NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
    scope      text NOT NULL,                              -- space separated granted scopes
    granted_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, client_id)
);

CREATE TABLE signing_keys (
    kid             text PRIMARY KEY,                      -- RFC 7638 SHA-256 JWK thumbprint
    alg             text NOT NULL,
    private_der_enc bytea NOT NULL,                        -- XChaCha20-Poly1305(nonce || ct) of PKCS#1 DER
    public_jwk      jsonb NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    active          boolean NOT NULL DEFAULT false,
    retired_at      timestamptz
);
CREATE UNIQUE INDEX signing_keys_one_active ON signing_keys (active) WHERE active;
