-- LDAPS client certificates (mutual TLS): expiry of the last certificate issued to each server
ALTER TABLE servers ADD COLUMN IF NOT EXISTS client_cert_expires timestamptz NULL;
