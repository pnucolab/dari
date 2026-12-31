-- labadm gids come from LABADM_GID_RANGE (default 90000-99999); the range is checked by dari
ALTER TABLE linux_groups DROP CONSTRAINT IF EXISTS linux_groups_labadm_gid_check;
ALTER TABLE linux_groups ADD CONSTRAINT linux_groups_labadm_gid_check CHECK (labadm_gid >= 1000);
