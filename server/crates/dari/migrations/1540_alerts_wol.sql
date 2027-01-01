-- last contact of a node, its network interface (Wake-on-LAN) and the alerts raised for it
ALTER TABLE servers ADD COLUMN last_seen timestamptz;
ALTER TABLE servers ADD COLUMN nic jsonb;
ALTER TABLE servers ADD COLUMN alerts jsonb NOT NULL DEFAULT '{}';
-- most dedicated GPUs seen in a report (a report with fewer raises an alert); cleared on edit
ALTER TABLE servers ADD COLUMN gpu_seen integer;
