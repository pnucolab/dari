-- Hosts reachable through the VPN that are not DARI servers (nothing installed on them).
-- Reachable by the members of the owner group and the allowed groups; neither = every VPN user.
CREATE TABLE vpn_hosts (
    id           bigserial PRIMARY KEY,
    name         text NOT NULL UNIQUE,
    ip           inet NOT NULL UNIQUE,
    lab_group_id bigint REFERENCES linux_groups(id) ON DELETE SET NULL,
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE vpn_host_groups (
    host_id  bigint NOT NULL REFERENCES vpn_hosts(id) ON DELETE CASCADE,
    group_id bigint NOT NULL REFERENCES linux_groups(id) ON DELETE CASCADE,
    PRIMARY KEY (host_id, group_id)
);
