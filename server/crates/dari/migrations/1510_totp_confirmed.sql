-- an OTP secret counts once a code from it was entered (until then the QR code can be re-issued);
-- secrets enrolled before this are confirmed
ALTER TABLE vpn ADD COLUMN totp_confirmed_at timestamptz;
UPDATE vpn SET totp_confirmed_at = now() WHERE totp_secret_enc IS NOT NULL;
