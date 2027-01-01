-- last resource report of a node (all-smi, pushed by node-sync every minute)
ALTER TABLE servers ADD COLUMN stats jsonb;
ALTER TABLE servers ADD COLUMN stats_at timestamptz;
-- count integrated GPUs (part of the CPU) in the GPU figures (advanced)
ALTER TABLE servers ADD COLUMN stats_igpu boolean NOT NULL DEFAULT false;
