-- Group / lab admins use the admin panel for their own groups and labs: their admin account
-- (created at their first admin login) has role 'group' and is linked to their Linux user.
ALTER TABLE admin_accounts ADD COLUMN IF NOT EXISTS role text NOT NULL DEFAULT 'admin';
ALTER TABLE admin_accounts DROP CONSTRAINT IF EXISTS admin_accounts_role_check;
ALTER TABLE admin_accounts ADD CONSTRAINT admin_accounts_role_check
    CHECK (role IN ('admin', 'group') AND (role = 'admin' OR (ldap_user IS NOT NULL AND NOT is_superuser)));
