-- Phase 5: separate admin panel (admin listener on a unix socket behind caddy-admin), dedicated
-- admin accounts (not portal users), access log retention (security review).

CREATE TABLE admin_accounts (
    id                   bigserial PRIMARY KEY,
    username             text NOT NULL UNIQUE CHECK (username ~ '^[a-z][a-z0-9_-]{2,31}$'),
    name                 text NOT NULL DEFAULT '',
    -- argon2id (PHC string)
    password_hash        text NOT NULL,
    -- set by another admin (creation / reset): a new password is chosen at the TOTP enrollment
    must_change_password boolean NOT NULL DEFAULT false,
    -- TOTP secret sealed with the secretbox key (AAD "dari:admin-totp"); NULL = not enrolled yet
    totp_secret_enc      bytea NULL,
    totp_last_step       bigint NULL,
    failed_logins        integer NOT NULL DEFAULT 0,
    locked_until         timestamptz NULL,
    created_at           timestamptz NOT NULL DEFAULT now(),
    created_by           text NULL,
    last_login_at        timestamptz NULL,
    disabled             boolean NOT NULL DEFAULT false
);

CREATE TABLE admin_sessions (
    id_hash    bytea PRIMARY KEY,
    admin_id   bigint NOT NULL REFERENCES admin_accounts(id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_seen  timestamptz NOT NULL DEFAULT now(),
    ip         inet NULL,
    user_agent text NOT NULL DEFAULT ''
);
CREATE INDEX admin_sessions_admin ON admin_sessions (admin_id);

-- pending TOTP enrollments (password already verified), single use, short-lived
CREATE TABLE admin_mfa_enroll (
    id_hash    bytea PRIMARY KEY,
    admin_id   bigint NOT NULL REFERENCES admin_accounts(id) ON DELETE CASCADE,
    secret_enc bytea NOT NULL,
    expires_at timestamptz NOT NULL
);

-- Access log: kept for at least 190 days, also after the user was removed; admin accounts and
-- unknown VPN names have no user row (actor = name at the time of the event).
ALTER TABLE logs DROP CONSTRAINT IF EXISTS logs_user_id_fkey;
ALTER TABLE logs ALTER COLUMN user_id DROP NOT NULL;
ALTER TABLE logs ADD CONSTRAINT logs_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE logs
    ADD COLUMN actor   text NOT NULL DEFAULT '',
    ADD COLUMN ip      inet NULL,
    ADD COLUMN failure boolean NOT NULL DEFAULT false;
UPDATE logs l SET actor = u.username FROM users u WHERE u.id = l.user_id;
UPDATE logs SET failure = true WHERE content ILIKE '%failed%';
CREATE INDEX logs_service_created ON logs (service, created_at DESC);

-- package requests decided in the admin panel (admin accounts are not users)
ALTER TABLE package_requests ADD COLUMN decided_by_admin text NULL;
