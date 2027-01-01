-- NFS export options per share ('' = the storage node default: rw,async,no_subtree_check,insecure,root_squash)
ALTER TABLE nfs_shares ADD COLUMN export_options text NOT NULL DEFAULT '';
