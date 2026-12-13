-- Per-endpoint ingest limits, added after the first deploy.
ALTER TABLE endpoints ADD COLUMN rate_limit_per_minute INTEGER NOT NULL DEFAULT 120;
ALTER TABLE endpoints ADD COLUMN max_body_bytes INTEGER NOT NULL DEFAULT 65536;
ALTER TABLE endpoints ADD COLUMN max_attempts INTEGER NOT NULL DEFAULT 6;
