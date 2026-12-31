-- Linux login records name their server: group admins review the logins on their own servers.
ALTER TABLE logs ADD COLUMN IF NOT EXISTS server_id bigint NULL REFERENCES servers(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS logs_server ON logs (server_id, id DESC) WHERE server_id IS NOT NULL;
UPDATE logs l SET server_id = s.id FROM servers s
 WHERE l.server_id IS NULL AND l.service = 'Linux' AND l.content LIKE 'Logged in to ' || s.domainname || ' %';
