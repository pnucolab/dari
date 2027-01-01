-- advanced: autofs mount options of a share ('' = the node's default)
ALTER TABLE nfs_shares ADD COLUMN mount_options text NOT NULL DEFAULT '';
-- what a node reports it mounts itself (NFS entries of /etc/fstab and of autofs maps not by DARI)
ALTER TABLE servers ADD COLUMN mount_report jsonb;
ALTER TABLE servers ADD COLUMN mount_report_at timestamptz;
