-- Admin account linked to a directory account: the admin login checks that user's LDAP password
ALTER TABLE admin_accounts ADD COLUMN IF NOT EXISTS ldap_user text NULL;
