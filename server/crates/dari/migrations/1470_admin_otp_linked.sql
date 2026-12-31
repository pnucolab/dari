-- An admin account linked to a directory user (ldap_user) signs in with that user's VPN OTP:
-- its own TOTP secret is no longer used.
UPDATE admin_accounts SET totp_secret_enc = NULL, totp_last_step = NULL WHERE ldap_user IS NOT NULL;
