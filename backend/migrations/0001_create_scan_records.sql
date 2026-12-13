-- Initial PostgreSQL schema for LinkShield scan metadata.
-- Apply this file once to the Neon database using its SQL Editor.
-- Do not add passwords, API keys, or raw secrets to findings.

CREATE TABLE IF NOT EXISTS scan_records (
    id UUID PRIMARY KEY,
    scan_type VARCHAR(32) NOT NULL
        CHECK (scan_type IN ('link', 'password_audit')),
    target TEXT NOT NULL,
    status VARCHAR(16) NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'completed', 'failed')),
    risk_score INTEGER NULL
        CHECK (risk_score IS NULL OR (risk_score >= 0 AND risk_score <= 100)),
    findings JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ NULL
);

CREATE INDEX IF NOT EXISTS ix_scan_records_created_at
    ON scan_records (created_at DESC);
