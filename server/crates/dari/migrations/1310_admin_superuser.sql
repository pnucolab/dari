-- Admin roles: superusers manage admin accounts, system settings (defaults, SMTP), lab admins
-- (group admins), sites and the dari-home server; regular admins run the day-to-day work.
-- Accounts that exist before this migration (the first admin) become superusers.
ALTER TABLE admin_accounts ADD COLUMN is_superuser boolean NOT NULL DEFAULT false;
UPDATE admin_accounts SET is_superuser = true;
