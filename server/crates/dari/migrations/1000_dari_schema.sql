-- DARI v2 portal schema. OAuth/OIDC tables are owned by the dari-oidc crate (migrations 2000+).

CREATE TABLE users (
    id              bigserial PRIMARY KEY,
    username        text NOT NULL UNIQUE CHECK (length(username) BETWEEN 1 AND 150),
    email           text NOT NULL DEFAULT '',
    name            text NOT NULL DEFAULT '',
    sta             text NOT NULL DEFAULT '',
    kind            text NOT NULL DEFAULT 'regular' CHECK (kind IN ('regular', 'guest')),
    is_active       boolean NOT NULL DEFAULT false,
    is_staff        boolean NOT NULL DEFAULT false,
    is_superuser    boolean NOT NULL DEFAULT false,
    is_groupadmin   boolean NOT NULL DEFAULT false,
    email_verified  boolean NOT NULL DEFAULT false,
    password_hash   text,                          -- guests only (argon2id PHC / legacy Django pbkdf2)
    date_joined     timestamptz NOT NULL DEFAULT now(),
    last_login      timestamptz,
    date_expire     date,
    date_removal    date
);
CREATE UNIQUE INDEX users_email_ci ON users (lower(email)) WHERE email <> '';

CREATE TABLE guest_info (
    user_id       bigint PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    institute     text NOT NULL DEFAULT '',
    date_of_birth date,
    mobile        text NOT NULL DEFAULT '',
    reference     text NOT NULL DEFAULT ''
);

CREATE TABLE linux_groups (
    id   bigserial PRIMARY KEY,
    name text NOT NULL UNIQUE CHECK (name ~ '^[a-z][a-z0-9_-]{0,30}$'),
    gid  integer NOT NULL UNIQUE CHECK (gid > 0)
);

CREATE TABLE linux_group_members (
    group_id bigint NOT NULL REFERENCES linux_groups(id) ON DELETE CASCADE,
    username text NOT NULL CHECK (username ~ '^[a-z][a-z0-9]{0,30}$'),
    PRIMARY KEY (group_id, username)
);
CREATE INDEX linux_group_members_username ON linux_group_members (username);

CREATE TABLE linux_accounts (
    user_id        bigint PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    username       text NOT NULL UNIQUE CHECK (username ~ '^[a-z][a-z0-9]{0,30}$'),
    uid            integer NOT NULL UNIQUE CHECK (uid > 0),
    group_id       bigint REFERENCES linux_groups(id) ON DELETE RESTRICT,
    shell          text NOT NULL DEFAULT '/bin/bash',
    provisioned_at timestamptz
);
CREATE INDEX linux_accounts_group ON linux_accounts (group_id);

CREATE TABLE group_admins (
    user_id  bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    group_id bigint NOT NULL REFERENCES linux_groups(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, group_id)
);

CREATE TABLE vpn (
    user_id         bigint PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    totp_secret_enc bytea,          -- NULL only for rows imported from Django until `totp.import` ran
    totp_last_step  bigint,
    created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE servers (
    id            bigserial PRIMARY KEY,
    domainname    text NOT NULL,
    ip            inet NOT NULL,
    port          integer CHECK (port BETWEEN 1 AND 65535),
    visible       boolean NOT NULL DEFAULT true,
    server_type   text NOT NULL DEFAULT 'compute' CHECK (server_type IN ('compute', 'storage')),
    api_key_hash  bytea NOT NULL UNIQUE,
    ldap_bind_set boolean NOT NULL DEFAULT false,
    wg_public_key text,
    wg_address    inet UNIQUE
);

CREATE TABLE server_allowed_groups (
    server_id bigint NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    group_id  bigint NOT NULL REFERENCES linux_groups(id) ON DELETE CASCADE,
    PRIMARY KEY (server_id, group_id)
);

CREATE TABLE nfs_shares (
    id          bigserial PRIMARY KEY,
    name        text NOT NULL UNIQUE,
    server_ip   inet NOT NULL,
    export_path text NOT NULL,
    mount_point text NOT NULL
);

CREATE TABLE nfs_share_groups (
    share_id bigint NOT NULL REFERENCES nfs_shares(id) ON DELETE CASCADE,
    group_id bigint NOT NULL REFERENCES linux_groups(id) ON DELETE CASCADE,
    PRIMARY KEY (share_id, group_id)
);

CREATE TABLE nfs_share_servers (
    share_id  bigint NOT NULL REFERENCES nfs_shares(id) ON DELETE CASCADE,
    server_id bigint NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    PRIMARY KEY (share_id, server_id)
);

CREATE TABLE wg_psks (
    server_a bigint NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    server_b bigint NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    psk_enc  bytea NOT NULL,
    PRIMARY KEY (server_a, server_b),
    CHECK (server_a < server_b)
);

CREATE TABLE settings (
    key   text PRIMARY KEY,
    value text NOT NULL DEFAULT ''
);

CREATE TABLE logs (
    id         bigserial PRIMARY KEY,
    user_id    bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    service    text NOT NULL,
    content    text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX logs_created ON logs (created_at DESC);
CREATE INDEX logs_user_created ON logs (user_id, created_at DESC);

CREATE TABLE sessions (
    id_hash      bytea PRIMARY KEY,
    user_id      bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    ip           inet,
    user_agent   text,
    mfa_at       timestamptz
);
CREATE INDEX sessions_user ON sessions (user_id);
CREATE INDEX sessions_expires ON sessions (expires_at);

CREATE TABLE user_tokens (
    id_hash    bytea PRIMARY KEY,
    user_id    bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    purpose    text NOT NULL CHECK (purpose IN ('verify_email', 'reset_password')),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    used_at    timestamptz
);
CREATE INDEX user_tokens_user ON user_tokens (user_id, purpose);

CREATE TABLE jobs (
    id           bigserial PRIMARY KEY,
    queue        text NOT NULL CHECK (queue IN ('serve', 'agent')),
    kind         text NOT NULL,
    payload      jsonb NOT NULL DEFAULT '{}'::jsonb,
    unique_key   text,
    run_at       timestamptz NOT NULL DEFAULT now(),
    attempts     integer NOT NULL DEFAULT 0,
    max_attempts integer NOT NULL DEFAULT 10,
    last_error   text,
    locked_until timestamptz,
    done_at      timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX jobs_pending ON jobs (queue, run_at) WHERE done_at IS NULL;
CREATE UNIQUE INDEX jobs_unique_pending ON jobs (unique_key) WHERE done_at IS NULL AND unique_key IS NOT NULL;
CREATE INDEX jobs_unique_key ON jobs (unique_key) WHERE unique_key IS NOT NULL;
