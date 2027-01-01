-- NFS storage is a role of any node (a storage server, or a compute / desktop server that also
-- exports shares), served by the one dari-client package
ALTER TABLE servers ADD COLUMN storage boolean NOT NULL DEFAULT false;
UPDATE servers SET storage = true WHERE server_type = 'storage';
