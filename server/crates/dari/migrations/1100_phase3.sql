-- Phase 3: sites (private NFS networks), owner labs, scratch, labadm groups, node ops queue,
-- nfssudo grants, package requests.

CREATE TABLE sites (
    id         bigserial PRIMARY KEY,
    name       text NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 64),
    nfs_subnet cidr NOT NULL
);

ALTER TABLE servers
    ADD COLUMN site_id            bigint NULL REFERENCES sites(id) ON DELETE SET NULL,
    ADD COLUMN nfs_ip             inet NULL,
    ADD COLUMN lab_group_id       bigint NULL REFERENCES linux_groups(id) ON DELETE SET NULL,
    ADD COLUMN scratch_dir        text NOT NULL DEFAULT '/scratch',
    ADD COLUMN scratch_purge_days integer NOT NULL DEFAULT 0 CHECK (scratch_purge_days BETWEEN 0 AND 3650);
CREATE UNIQUE INDEX servers_site_nfs_ip ON servers (site_id, nfs_ip) WHERE site_id IS NOT NULL AND nfs_ip IS NOT NULL;

-- a site deleted: its servers lose their private address too
CREATE FUNCTION servers_site_cleared() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.site_id IS NULL AND OLD.site_id IS NOT NULL THEN
        NEW.nfs_ip := NULL;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER servers_site_cleared BEFORE UPDATE OF site_id ON servers
    FOR EACH ROW EXECUTE FUNCTION servers_site_cleared();

ALTER TABLE linux_groups
    ADD COLUMN labadm_gid integer UNIQUE NULL CHECK (labadm_gid BETWEEN 90000 AND 99999);

CREATE TABLE node_ops (
    id               bigserial PRIMARY KEY,
    server_id        bigint NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    kind             text NOT NULL,
    payload          jsonb NOT NULL,
    status           text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'done', 'failed')),
    result           jsonb,
    requested_by     bigint NULL REFERENCES users(id) ON DELETE SET NULL,
    origin_server_id bigint NULL,
    attempts         integer NOT NULL DEFAULT 0,
    created_at       timestamptz NOT NULL DEFAULT now(),
    started_at       timestamptz,
    finished_at      timestamptz
);
CREATE INDEX node_ops_queue ON node_ops (server_id, status, id);
CREATE INDEX node_ops_origin ON node_ops (origin_server_id, id) WHERE origin_server_id IS NOT NULL;

CREATE FUNCTION node_ops_notify() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('dari_node_ops', NEW.server_id::text);
    RETURN NEW;
END $$;
CREATE TRIGGER node_ops_notify AFTER INSERT OR UPDATE OF status ON node_ops
    FOR EACH ROW WHEN (NEW.status = 'queued') EXECUTE FUNCTION node_ops_notify();

CREATE TABLE nfssudo_sessions (
    token_hash bytea PRIMARY KEY,
    server_id  bigint NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    user_id    bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL
);
CREATE INDEX nfssudo_sessions_expires ON nfssudo_sessions (expires_at);

CREATE TABLE package_requests (
    id         bigserial PRIMARY KEY,
    server_id  bigint NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    user_id    bigint NULL REFERENCES users(id) ON DELETE SET NULL,
    action     text NOT NULL CHECK (action IN ('install', 'remove')),
    packages   text[] NOT NULL,
    reason     text NOT NULL DEFAULT '',
    status     text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected', 'done', 'failed')),
    decided_by bigint NULL REFERENCES users(id) ON DELETE SET NULL,
    decided_at timestamptz,
    note       text NOT NULL DEFAULT '',
    result     text,
    created_at timestamptz NOT NULL DEFAULT now(),
    node_op_id bigint NULL REFERENCES node_ops(id) ON DELETE SET NULL
);
CREATE INDEX package_requests_server ON package_requests (server_id, id);
CREATE INDEX package_requests_status ON package_requests (status, id);

-- LabAdmin audit lines carry the labs (linux_groups ids) they concern
ALTER TABLE logs ADD COLUMN lab_ids bigint[] NULL;
CREATE INDEX logs_lab_ids ON logs USING gin (lab_ids) WHERE lab_ids IS NOT NULL;
