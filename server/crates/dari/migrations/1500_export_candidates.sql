-- directories a storage server reports as exportable (file system mount points and their
-- first-level directories), offered when an NFS share is added
ALTER TABLE servers ADD COLUMN export_candidates text[] NOT NULL DEFAULT '{}';
