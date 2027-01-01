-- An OTP being set up through an email link (otp_setup token): it replaces the VPN OTP only
-- once a code of it was entered, so the old one keeps working until then.
CREATE TABLE otp_pending (
    user_id    bigint PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    secret_enc bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
