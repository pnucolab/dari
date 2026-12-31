-- Address ranges from which servers may enroll themselves while installing (dari-client)
CREATE TABLE IF NOT EXISTS enroll_ranges (
    id bigserial PRIMARY KEY,
    spec text NOT NULL,
    first_ip inet NOT NULL,
    last_ip inet NOT NULL,
    server_type text NOT NULL CHECK (server_type IN ('compute', 'desktop')),
    allowed_groups bigint[] NOT NULL DEFAULT '{}',
    lab_group_id bigint NULL REFERENCES linux_groups (id) ON DELETE SET NULL,
    created_by text NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK (family(first_ip) = family(last_ip) AND first_ip <= last_ip)
);
-- enrolled = registered through an enrollment range (may re-enroll from the same address)
ALTER TABLE servers ADD COLUMN IF NOT EXISTS enrolled boolean NOT NULL DEFAULT false;
