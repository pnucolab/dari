-- Desktop servers: connected like compute servers (LDAP logins, NFS, owner lab), listed apart.
ALTER TABLE servers DROP CONSTRAINT IF EXISTS servers_server_type_check;
ALTER TABLE servers ADD CONSTRAINT servers_server_type_check CHECK (server_type IN ('compute', 'desktop', 'storage'));
