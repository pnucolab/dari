-- Homes of deactivated users are removed per server (0 = never); accounts are never removed
-- automatically any more (date_removal is only set by an admin's explicit removal).
ALTER TABLE servers ADD COLUMN IF NOT EXISTS home_removal_days integer NOT NULL DEFAULT 0
    CHECK (home_removal_days BETWEEN 0 AND 3650);
CREATE TABLE IF NOT EXISTS home_removals (
    user_id bigint NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    server_id bigint NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    removed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, server_id)
);
-- pending automatic removals of the old policy are cancelled
UPDATE users SET date_removal = NULL WHERE NOT is_active AND date_removal IS NOT NULL AND date_removal > CURRENT_DATE;
